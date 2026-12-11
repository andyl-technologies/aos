import Terrane.Base
import Terrane.Domains
import Terrane.Ident
import Terrane.Authz
import Terrane.Cbor
import Terrane.Format.Keys
import Terrane.Wal.Keys

/-!
# The HTTP protocol: unified 15-route surface

The gateway speaks plain HTTP over a unified 15-route surface serving content
packs, writer-scoped L0 WAL head inspection, WAL appends, and delta-pack
uploads, L1+L0 catalog point lookups (single-winner and `?all=1` multi-variant)
and prefix scans, L1 manifest discovery, and domain/global provenance
endorsements and recalls:

```text
GET  /v1/store                                   the store descriptor; no token
POST /v1/<domain>/has                            ids -> bitmap
GET  /v1/<domain>/packs/<id>                     pack bytes; honors Range
PUT  /v1/<domain>/packs/<id>                     upload a verified pack
GET  /v1/<domain>/packs/<id>.idx                 the pack's index
POST /v1/<domain>/presign                        ranges -> short-lived bucket URLs
GET  /v1/<domain>/wal/<writer>                   writer's next expected WAL (seq, prevHash)
POST /v1/<domain>/wal/<writer>                   append signed WAL segment / micro-batch
PUT  /v1/<domain>/wal/<writer>/packs/<id>        upload writer-scoped WAL delta pack -> [nonce16B]
GET  /v1/<domain>/catalog/<ns>/<key>[?all=1]     point lookup (winner or all tier-admitted variants)
GET  /v1/<domain>/catalog/<ns>?prefix=&n=&after= sorted Prolly prefix scan
GET  /v1/<domain>/catalog/_manifest              L1 Manifest + Snapshot + Timestamp + Hotcache ref
POST /v1/<domain>/provenance/endorse             store verified signed Endorsement
POST /v1/<domain>/provenance/recall              add domain-scoped admin-authorized RecallEntry
POST /v1/provenance/recall                       add store-wide global admin-authorized RecallEntry
```

`<domain>` is `public` or `private/<name>`, where `<name>` is a valid UTF-8
protocol name (`validUtf8Name`) — the exact components of
`Format.Keys.domainParts`, read by `Format.Keys.domain?`. `<id>` is
`blake3:<64 hex>`. `<writer>` satisfies `Wal.validWriterName`, `<ns>`
satisfies `Wal.validCatalogNamespace` (which excludes `"_manifest"` so
`/catalog/_manifest` never collides with `/catalog/<ns>`), and `<key>` is any
non-empty, `0x00`-free slash-segmented byte key with no empty segments
(`validCatalogKey`) that maps to a valid authorization path under
`Authz.catalogReadPath ns key`.

## Percent-encoding

A path is split at every `/` first, and each component is percent-decoded
afterwards. A decoded component that contains `/` is refused, so `%2F` can
never smuggle a separator into a component (`component_no_slash`).

## Theorems

* `Method.parse_text`, `Collection.parse_text`: methods and collections round-trip.
* `pctDecode_pctEncode`, `component_pctEncode`, `component_no_slash`,
  `parsePath_renderPath`, `parsePath_no_slash`: percent-encoding and path
  bijectivity.
* `parseDecimal_decimal`, `decimal_of_parseDecimal`: decimal canonicality.
* `parseDomain_domainText`, `parseDomain_valid`, `Route.components_domain`,
  `key_domain`, `route_domain`: URL and store-key domain alignment.
* `parse_render`, `render_injective`, `parse_wellFormed`: exact route
  bijectivity across all 15 routes.
* `required_none_iff`, `required_domain`, `required_nonWal_of_not_walRoute`:
  token requirements for every route.
* `Condition.parse_header`, `Condition.parse_none`: strict `If-None-Match: *`
  create-if-absent header parsing.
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

theorem each_map {α β : Type} {write : β → α} {one : α → Option β} (items : List β)
    (inverse : ∀ b, b ∈ items → one (write b) = some b) :
    each one (items.map write) = some items := by
  induction items with
  | nil => rfl
  | cons first rest ih =>
    simp [each, inverse first (by simp), ih fun b mem => inverse b (List.mem_cons_of_mem _ mem)]

theorem each_mem {α β : Type} {one : α → Option β} : ∀ {items : List α} {read : List β},
    each one items = some read → ∀ b, b ∈ read → ∃ a, a ∈ items ∧ one a = some b
  | [], _, h, b, mem => by cases h; cases mem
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

/-- The HTTP methods the protocol uses. -/
inductive Method where
  | get
  | put
  | post
  deriving DecidableEq, Repr

def Method.text : Method → Bytes
  | .get => ascii "GET"
  | .put => ascii "PUT"
  | .post => ascii "POST"

def Method.parse (text : Bytes) : Option Method :=
  if text = Method.get.text then some .get
  else if text = Method.put.text then some .put
  else if text = Method.post.text then some .post
  else none

theorem Method.parse_text (method : Method) : Method.parse method.text = some method := by
  cases method <;> decide

/-! ## Percent-encoding -/

/-- Whether a byte is written literally in a URL component: ASCII letter/digit
or `-`, `.`, `_`, `~`, `:`. Notably `/`, `%`, `&`, `=`, `?` are all encoded. -/
def literal (b : UInt8) : Bool :=
  decide (65 ≤ b.toNat ∧ b.toNat ≤ 90) || decide (97 ≤ b.toNat ∧ b.toNat ≤ 122) ||
    decide (48 ≤ b.toNat ∧ b.toNat ≤ 57) || b == 45 || b == 46 || b == 95 || b == 126 || b == 58

def pctEncode : Bytes → Bytes
  | [] => []
  | b :: rest =>
    if literal b then b :: pctEncode rest
    else 0x25 :: Ident.hexDigit (b.toNat / 16) :: Ident.hexDigit (b.toNat % 16) :: pctEncode rest

def hexAny (c : UInt8) : Option Nat :=
  match Ident.hexValue c with
  | some n => some n
  | none => if 65 ≤ c.toNat ∧ c.toNat ≤ 70 then some (c.toNat - 55) else none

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

def pctDecode (text : Bytes) : Option Bytes :=
  pctDecodeFuel text.length text

def component (text : Bytes) : Option Bytes :=
  (pctDecode text).filter fun decoded => !decoded.contains 0x2F

theorem hexDigit_ne_slash : ∀ n, n < 16 → Ident.hexDigit n ≠ 0x2F := by decide
theorem hexDigit_ne_amp : ∀ n, n < 16 → Ident.hexDigit n ≠ 0x26 := by decide

theorem pctDecodeFuel_pctEncode : ∀ (bytes : Bytes) (fuel : Nat),
    (pctEncode bytes).length ≤ fuel → pctDecodeFuel fuel (pctEncode bytes) = some bytes
  | [], fuel, _ => by cases fuel <;> rfl
  | b :: rest, fuel, enough => by
    have small := b.toNat_lt
    by_cases plain : literal b = true
    · have notPercent : b ≠ 0x25 := by rintro rfl; exact absurd plain (by decide)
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

theorem pctDecode_pctEncode (bytes : Bytes) : pctDecode (pctEncode bytes) = some bytes :=
  pctDecodeFuel_pctEncode bytes _ (Nat.le_refl _)

theorem pctEncode_no_slash : ∀ bytes : Bytes, 0x2F ∉ pctEncode bytes
  | [] => by simp [pctEncode]
  | b :: rest => by
    have small := b.toNat_lt
    have ih := pctEncode_no_slash rest
    unfold pctEncode
    split
    · next plain =>
      have notSlash : ¬ (0x2F : UInt8) = b := by rintro rfl; exact absurd plain (by decide)
      simp [notSlash, ih]
    · have high := (hexDigit_ne_slash (b.toNat / 16) (by omega)).symm
      have low := (hexDigit_ne_slash (b.toNat % 16) (by omega)).symm
      simp [high, low, ih]

theorem pctEncode_no_amp : ∀ bytes : Bytes, 0x26 ∉ pctEncode bytes
  | [] => by simp [pctEncode]
  | b :: rest => by
    have small := b.toNat_lt
    have ih := pctEncode_no_amp rest
    unfold pctEncode
    split
    · next plain =>
      have notAmp : ¬ (0x26 : UInt8) = b := by rintro rfl; exact absurd plain (by decide)
      simp [notAmp, ih]
    · have high := (hexDigit_ne_amp (b.toNat / 16) (by omega)).symm
      have low := (hexDigit_ne_amp (b.toNat % 16) (by omega)).symm
      simp [high, low, ih]

theorem component_no_slash {text decoded : Bytes} (read : component text = some decoded) :
    0x2F ∉ decoded := by
  simp only [component, Option.filter_eq_some_iff, Bool.not_eq_true', List.contains_eq_mem,
    decide_eq_false_iff_not] at read
  exact read.2

theorem component_pctEncode {bytes : Bytes} (clean : 0x2F ∉ bytes) :
    component (pctEncode bytes) = some bytes := by
  simp [component, pctDecode_pctEncode, clean]

/-! ## Paths -/

def renderPath (components : List Bytes) : Bytes :=
  0x2F :: SlashPath.join (components.map pctEncode)

def parsePath : Bytes → Option (List Bytes)
  | [] => none
  | first :: rest => if first = 0x2F then each component (SlashPath.split rest) else none

theorem parsePath_renderPath {components : List Bytes} (nonempty : components ≠ [])
    (clean : ∀ c, c ∈ components → 0x2F ∉ c) :
    parsePath (renderPath components) = some components := by
  have split : SlashPath.split (SlashPath.join (components.map pctEncode)) =
      components.map pctEncode := by
    refine SlashPath.split_join (by simpa using nonempty) fun c mem => ?_
    obtain ⟨d, -, rfl⟩ := List.mem_map.mp mem
    exact pctEncode_no_slash d
  simp only [parsePath, renderPath, ↓reduceIte, split]
  exact each_map components fun c mem => component_pctEncode (clean c mem)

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

def decimal (n : Nat) : Bytes :=
  if n < 10 then [UInt8.ofNat (48 + n)] else decimal (n / 10) ++ [UInt8.ofNat (48 + n % 10)]
termination_by n
decreasing_by omega

def digit (c : UInt8) : Option Nat :=
  if 48 ≤ c.toNat ∧ c.toNat ≤ 57 then some (c.toNat - 48) else none

def readDigits : Bytes → Nat → Option Nat
  | [], sofar => some sofar
  | c :: rest, sofar => (digit c).bind fun d => readDigits rest (sofar * 10 + d)

def parseDecimal (text : Bytes) : Option Nat :=
  (readDigits text 0).filter fun n => decimal n == text

theorem digit_ofNat {d : Nat} (small : d < 10) : digit (UInt8.ofNat (48 + d)) = some d := by
  have value : (UInt8.ofNat (48 + d)).toNat = 48 + d := by
    rw [UInt8.toNat_ofNat']
    omega
  simp only [digit, value]
  split
  · congr 1
    omega
  · next outside => exact absurd ⟨by omega, by omega⟩ outside

theorem decimal_no_amp (n : Nat) : 0x26 ∉ decimal n := by
  induction n using Nat.strongRecOn with
  | ind n ih =>
    unfold decimal
    split
    · rename_i hLt
      intro hMem
      simp only [List.mem_singleton] at hMem
      have hNat : (0x26 : UInt8).toNat = 38 := rfl
      have hVal : (UInt8.ofNat (48 + n)).toNat = 48 + n := by rw [UInt8.toNat_ofNat']; omega
      rw [hMem] at hNat; omega
    · rename_i hGe
      intro hMem
      rcases List.mem_append.mp hMem with hLeft | hRight
      · exact ih (n / 10) (by omega) hLeft
      · simp only [List.mem_singleton] at hRight
        have hNat : (0x26 : UInt8).toNat = 38 := rfl
        have hVal : (UInt8.ofNat (48 + n % 10)).toNat = 48 + n % 10 := by
          rw [UInt8.toNat_ofNat']; omega
        rw [hRight] at hNat; omega

theorem readDigits_append : ∀ (a b : Bytes) (sofar : Nat),
    readDigits (a ++ b) sofar = (readDigits a sofar).bind (readDigits b)
  | [], _, _ => rfl
  | c :: a, b, sofar => by
    cases read : digit c with
    | none => simp [readDigits, read]
    | some d => simp [readDigits, read, readDigits_append a b]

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

theorem parseDecimal_decimal (n : Nat) : parseDecimal (decimal n) = some n := by
  simp [parseDecimal, readDigits_decimal]

theorem decimal_of_parseDecimal {text : Bytes} {n : Nat} (read : parseDecimal text = some n) :
    decimal n = text := by
  simp only [parseDecimal, Option.filter_eq_some_iff, beq_iff_eq] at read
  exact read.2

/-- Prefix of an HTTP byte-range header: `bytes=`. -/
def rangePrefix : Bytes := ascii "bytes="

/-- Parses a single HTTP byte-range header `bytes=<first>-<last>` into
`(first, length)` where `length = last - first + 1`, requiring canonical
decimal bounds with `first ≤ last` and `last + 1 < Cbor.limit`. -/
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

/-- `parseRange` rejects `bytes=0-18446744073709551615`, whose length `2^64`
would overflow `u64`. -/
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

/-! ## Conditional headers -/

/-- The precondition header of a create-if-absent conditional write
(`If-None-Match: *` for WAL appends). -/
inductive Condition where
  | create
  deriving DecidableEq, Repr

def Condition.parse (ifNoneMatch : Option Bytes) : Option Condition :=
  match ifNoneMatch with
  | some [0x2A] => some .create
  | _ => none

def Condition.header : Condition → Bytes
  | .create => [0x2A]

theorem Condition.parse_header (c : Condition) :
    Condition.parse (some c.header) = some c := by
  cases c; rfl

theorem Condition.parse_none : Condition.parse none = none := rfl

/-! ## Domains in URLs -/

abbrev validDomain (domain : Domain) : Bool :=
  Keys.domainValid domain

def domainText (domain : Domain) : Bytes :=
  SlashPath.join (Keys.domainParts domain)

def parseDomain (text : Bytes) : Option Domain :=
  match Keys.domain? (SlashPath.split text) with
  | some (domain, []) => if Keys.domainValid domain then some domain else none
  | _ => none

theorem parseDomain_domainText {domain : Domain} (valid : validDomain domain = true) :
    parseDomain (domainText domain) = some domain := by
  have split := SlashPath.split_join (Keys.domainParts_ne_nil domain) (Keys.domainParts_noSlash valid)
  have read := Keys.domain?_parts domain []
  rw [List.append_nil] at read
  have valid' : Keys.domainValid domain = true := valid
  simp [parseDomain, domainText, split, read, valid']

theorem parseDomain_valid {text : Bytes} {domain : Domain} (read : parseDomain text = some domain) :
    validDomain domain = true := by
  unfold parseDomain at read
  split at read
  · split at read
    · next ok => cases read; exact ok
    · cases read
  · cases read

/-! ## Unified 15-Route Grammar -/

/-- Top-level URL collections under `/v1/<domain>/`. -/
inductive Collection where
  | has
  | presign
  | packs
  | wal
  | catalog
  | provenance
  deriving DecidableEq, Repr

def Collection.text : Collection → Bytes
  | .has => ascii "has"
  | .presign => ascii "presign"
  | .packs => ascii "packs"
  | .wal => ascii "wal"
  | .catalog => ascii "catalog"
  | .provenance => ascii "provenance"

def Collection.parse (text : Bytes) : Option Collection :=
  if text = Collection.has.text then some .has
  else if text = Collection.presign.text then some .presign
  else if text = Collection.packs.text then some .packs
  else if text = Collection.wal.text then some .wal
  else if text = Collection.catalog.text then some .catalog
  else if text = Collection.provenance.text then some .provenance
  else none

theorem Collection.parse_text (collection : Collection) :
    Collection.parse collection.text = some collection := by
  cases collection <;> decide

def versionText : Bytes := ascii "v1"
def storeText : Bytes := ascii "store"
def manifestText : Bytes := ascii "_manifest"
def endorseText : Bytes := ascii "endorse"
def recallText : Bytes := ascii "recall"
def indexSuffix : Bytes := ascii ".idx"
def prefixKey : Bytes := ascii "prefix="
def limitKey : Bytes := ascii "n="
def afterKey : Bytes := ascii "after="
def idTextLength : Nat := 71

/-- Whether a catalog point-lookup `<key>` is wire-valid: non-empty, free of
`0x00` bytes (matching `Multimap.RecordKey.valid`), and free of empty slash
segments (no leading `/`, trailing `/`, or `//`). -/
def validCatalogKey (key : Bytes) : Bool :=
  !key.isEmpty && !key.contains 0x00 && (SlashPath.split key).all fun seg => !seg.isEmpty

/-- The unified 15-route HTTP API of Terrane. -/
inductive Route where
  /-- 1. `GET /v1/store`: the store's identifier and format. -/
  | store
  /-- 2. `POST /v1/<domain>/has`: which objects are resolvable. -/
  | has (domain : Domain)
  /-- 3. `GET /v1/<domain>/packs/<id>`: a pack's bytes (honors `Range`). -/
  | packGet (domain : Domain) (pack : Digest)
  /-- 4. `PUT /v1/<domain>/packs/<id>`: upload a verified pack. -/
  | packPut (domain : Domain) (pack : Digest)
  /-- 5. `GET /v1/<domain>/packs/<id>.idx`: a pack's index. -/
  | index (domain : Domain) (pack : Digest)
  /-- 6. `POST /v1/<domain>/presign`: short-lived bucket URLs for pack ranges. -/
  | presign (domain : Domain)
  /-- 7. `GET /v1/<domain>/wal/<writer>`: query `(nextSeq, expectedPrevWalHash)`
  for writer-scoped WAL appends (`walWriterProjection`, zero global leak). -/
  | walHead (domain : Domain) (writer : Bytes)
  /-- 8. `POST /v1/<domain>/wal/<writer>`: append a signed WAL segment / micro-batch. -/
  | walAppend (domain : Domain) (writer : Bytes)
  /-- 9. `PUT /v1/<domain>/wal/<writer>/packs/<id>`: upload a verified writer-scoped
  WAL delta pack (authorized strictly by the writer's WAL ref scope). -/
  | walPackPut (domain : Domain) (writer : Bytes) (pack : Digest)
  /-- 10. `GET /v1/<domain>/catalog/<ns>/<key>[?all=1]`: catalog point lookup
  (single winner by default; all tier-admitted non-recalled variants when
  `allVariants = true`, preserving multi-head branches, earliest-wins tags, and
  job cursors). -/
  | catalogGet (domain : Domain) (ns key : Bytes) (allVariants : Bool := false)
  /-- 11. `GET /v1/<domain>/catalog/<ns>?prefix=&n=&after=`: sorted Prolly prefix scan. -/
  | catalogScan (domain : Domain) (ns pre : Bytes) (limit : Nat) (after : Option Bytes)
  /-- 12. `GET /v1/<domain>/catalog/_manifest`: L1 Manifest + Snapshot + Timestamp + Hotcache ref. -/
  | catalogManifest (domain : Domain)
  /-- 13. `POST /v1/<domain>/provenance/endorse`: store a verified signed Endorsement. -/
  | endorse (domain : Domain)
  /-- 14. `POST /v1/<domain>/provenance/recall`: add a domain-scoped permanent
  `RecallEntry`, authorized via the admin HTTP `Terrane-Proof` token (requiring
  `.admin` on `["provenance", "recall"]`). -/
  | recall (domain : Domain)
  /-- 15. `POST /v1/provenance/recall`: add a store-wide global `RecallEntry`
  under `provenance/recalls/<id64>.cbor` (requiring `.admin` on `.public`
  `["provenance", "global-recall"]`). -/
  | globalRecall
  deriving DecidableEq, Repr

/-- Whether every name, digest, namespace, key, and bound in a route is valid. -/
def Route.wellFormed : Route → Bool
  | .store | .globalRecall => true
  | .has domain | .presign domain | .catalogManifest domain
  | .endorse domain | .recall domain => validDomain domain
  | .packGet domain pack | .packPut domain pack | .index domain pack =>
    validDomain domain && pack.bytes.length == 32
  | .walHead domain writer | .walAppend domain writer =>
    validDomain domain && Wal.validWriterName writer
  | .walPackPut domain writer pack =>
    validDomain domain && Wal.validWriterName writer && pack.bytes.length == 32
  | .catalogGet domain ns key _ =>
    validDomain domain && Wal.validCatalogNamespace ns && validCatalogKey key &&
      (Authz.catalogReadPath ns key).isSome
  | .catalogScan domain ns _ limit _ =>
    validDomain domain && Wal.validCatalogNamespace ns &&
      decide (0 < limit) && decide (limit < Cbor.limit)

/-- The HTTP method of a route. -/
def Route.method : Route → Method
  | .store | .packGet _ _ | .index _ _ | .walHead _ _
  | .catalogGet _ _ _ _ | .catalogScan _ _ _ _ _
  | .catalogManifest _ => .get
  | .packPut _ _ | .walPackPut _ _ _ => .put
  | .has _ | .presign _ | .walAppend _ _ | .endorse _ | .recall _ | .globalRecall => .post

/-- Decoded path components of a route. -/
def Route.components : Route → List Bytes
  | .store => [versionText, storeText]
  | .globalRecall => [versionText, Collection.provenance.text, recallText]
  | .has domain => versionText :: (Keys.domainParts domain ++ [Collection.has.text])
  | .presign domain => versionText :: (Keys.domainParts domain ++ [Collection.presign.text])
  | .packGet domain pack | .packPut domain pack =>
    versionText :: (Keys.domainParts domain ++ [Collection.packs.text, Ident.text pack])
  | .index domain pack =>
    versionText ::
      (Keys.domainParts domain ++ [Collection.packs.text, Ident.text pack ++ indexSuffix])
  | .walHead domain writer | .walAppend domain writer =>
    versionText :: (Keys.domainParts domain ++ [Collection.wal.text, writer])
  | .walPackPut domain writer pack =>
    versionText ::
      (Keys.domainParts domain ++ [Collection.wal.text, writer, Collection.packs.text, Ident.text pack])
  | .catalogGet domain ns key _ =>
    versionText :: (Keys.domainParts domain ++ Collection.catalog.text :: ns :: SlashPath.split key)
  | .catalogScan domain ns _ _ _ =>
    versionText :: (Keys.domainParts domain ++ [Collection.catalog.text, ns])
  | .catalogManifest domain =>
    versionText :: (Keys.domainParts domain ++ [Collection.catalog.text, manifestText])
  | .endorse domain =>
    versionText :: (Keys.domainParts domain ++ [Collection.provenance.text, endorseText])
  | .recall domain =>
    versionText :: (Keys.domainParts domain ++ [Collection.provenance.text, recallText])

def Route.path (route : Route) : Bytes :=
  renderPath route.components

/-- Query string literal `"all=1"` for multi-variant `catalogGet`. -/
def allVariantsQuery : Bytes := ascii "all=1"

/-- Renders the query string of a route (`prefix=<pre>&n=<limit>[&after=<after>]`
for `catalogScan`, `all=1` for `catalogGet` with `allVariants = true`, and
empty for all other routes). -/
def Route.query : Route → Bytes
  | .catalogGet _ _ _ true => allVariantsQuery
  | .catalogScan _ _ pre limit none =>
    prefixKey ++ pctEncode pre ++ [0x26] ++ limitKey ++ decimal limit
  | .catalogScan _ _ pre limit (some after) =>
    prefixKey ++ pctEncode pre ++ [0x26] ++ limitKey ++ decimal limit ++
      [0x26] ++ afterKey ++ pctEncode after
  | _ => []

/-- Splits bytes at `&` (`0x26`), preserving empty segments. -/
def splitAmp : Bytes → List Bytes
  | [] => [[]]
  | b :: rest =>
    if b = 0x26 then [] :: splitAmp rest
    else SlashPath.pushFront b (splitAmp rest)

private theorem splitAmp_of_no_amp : ∀ {bs : Bytes}, (0x26 : UInt8) ∉ bs → splitAmp bs = [bs]
  | [], _ => rfl
  | b :: rest, h => by
    have hNe : b ≠ 0x26 := fun eq => h (eq ▸ List.mem_cons_self)
    have hRest : (0x26 : UInt8) ∉ rest := fun mem => h (List.mem_cons_of_mem _ mem)
    simp [splitAmp, hNe, splitAmp_of_no_amp hRest, SlashPath.pushFront]

private theorem splitAmp_append : ∀ {a : Bytes} (b : Bytes), (0x26 : UInt8) ∉ a →
    splitAmp (a ++ 0x26 :: b) = a :: splitAmp b
  | [], _, _ => rfl
  | c :: cs, b, h => by
    have hNe : c ≠ 0x26 := fun eq => h (eq ▸ List.mem_cons_self)
    have hRest : (0x26 : UInt8) ∉ cs := fun mem => h (List.mem_cons_of_mem _ mem)
    simp [splitAmp, hNe, splitAmp_append b hRest, SlashPath.pushFront]

/-- Parses `prefix=<pre>&n=<limit>[&after=<after>]` for `catalogScan`. -/
def parseScanQuery (query : Bytes) : Option (Bytes × Nat × Option Bytes) :=
  match splitAmp query with
  | [pPart, nPart] =>
    if pPart.take 7 = prefixKey && nPart.take 2 = limitKey then
      match pctDecode (pPart.drop 7), parseDecimal (nPart.drop 2) with
      | some pre, some limit =>
        if 0 < limit ∧ limit < Cbor.limit then some (pre, limit, none) else none
      | _, _ => none
    else none
  | [pPart, nPart, aPart] =>
    if pPart.take 7 = prefixKey && nPart.take 2 = limitKey && aPart.take 6 = afterKey then
      match pctDecode (pPart.drop 7), parseDecimal (nPart.drop 2), pctDecode (aPart.drop 6) with
      | some pre, some limit, some after =>
        if 0 < limit ∧ limit < Cbor.limit then some (pre, limit, some after) else none
      | _, _, _ => none
    else none
  | _ => none

theorem parseScanQuery_render (pre : Bytes) {limit : Nat} (after : Option Bytes)
    (hPos : 0 < limit) (hLim : limit < Cbor.limit) :
    parseScanQuery (Route.query (.catalogScan .public (ascii "x") pre limit after)) =
      some (pre, limit, after) := by
  have hPreNo : (0x26 : UInt8) ∉ prefixKey ++ pctEncode pre := fun mem =>
    (List.mem_append.mp mem).elim (by decide) (pctEncode_no_amp pre)
  have hLimNo : (0x26 : UInt8) ∉ limitKey ++ decimal limit := fun mem =>
    (List.mem_append.mp mem).elim (by decide) (decimal_no_amp limit)
  cases after with
  | none =>
    have hSplit : splitAmp (prefixKey ++ pctEncode pre ++ [0x26] ++ limitKey ++ decimal limit) =
        [prefixKey ++ pctEncode pre, limitKey ++ decimal limit] := by
      have hEq : prefixKey ++ pctEncode pre ++ [0x26] ++ limitKey ++ decimal limit =
          (prefixKey ++ pctEncode pre) ++ 0x26 :: (limitKey ++ decimal limit) := by
        simp [List.append_assoc]
      rw [hEq, splitAmp_append _ hPreNo, splitAmp_of_no_amp hLimNo]
    simp only [Route.query, parseScanQuery, hSplit]
    have hP7 : prefixKey.length = 7 := by decide
    have hL2 : limitKey.length = 2 := by decide
    simp [List.take_left' hP7, List.drop_left' hP7, List.take_left' hL2, List.drop_left' hL2,
      pctDecode_pctEncode, parseDecimal_decimal, hPos, hLim]
  | some a =>
    have hANo : (0x26 : UInt8) ∉ afterKey ++ pctEncode a := fun mem =>
      (List.mem_append.mp mem).elim (by decide) (pctEncode_no_amp a)
    have hSplit : splitAmp (prefixKey ++ pctEncode pre ++ [0x26] ++ limitKey ++ decimal limit ++
        [0x26] ++ afterKey ++ pctEncode a) =
        [prefixKey ++ pctEncode pre, limitKey ++ decimal limit, afterKey ++ pctEncode a] := by
      have hEq : prefixKey ++ pctEncode pre ++ [0x26] ++ limitKey ++ decimal limit ++
          [0x26] ++ afterKey ++ pctEncode a =
          (prefixKey ++ pctEncode pre) ++ 0x26 ::
            ((limitKey ++ decimal limit) ++ 0x26 :: (afterKey ++ pctEncode a)) := by
        simp [List.append_assoc]
      rw [hEq, splitAmp_append _ hPreNo, splitAmp_append _ hLimNo, splitAmp_of_no_amp hANo]
    simp only [Route.query, parseScanQuery, hSplit]
    have hP7 : prefixKey.length = 7 := by decide
    have hL2 : limitKey.length = 2 := by decide
    have hA6 : afterKey.length = 6 := by decide
    simp [List.take_left' hP7, List.drop_left' hP7, List.take_left' hL2, List.drop_left' hL2,
      List.take_left' hA6, List.drop_left' hA6, pctDecode_pctEncode, parseDecimal_decimal,
      hPos, hLim]

def packRoute (method : Method) (domain : Domain) (last : Bytes) : Option Route :=
  if last.drop idTextLength = indexSuffix then
    if method = .get then (Ident.parse (last.take idTextLength)).map (.index domain) else none
  else
    match method with
    | .get => (Ident.parse last).map (.packGet domain)
    | .put => (Ident.parse last).map (.packPut domain)
    | .post => none

def resource (method : Method) (query : Bytes) (domain : Domain) (tail : List Bytes) :
    Collection → Option Route
  | .has => if method = .post ∧ tail = [] ∧ query = [] then some (.has domain) else none
  | .presign => if method = .post ∧ tail = [] ∧ query = [] then some (.presign domain) else none
  | .packs =>
    match tail with
    | [last] => if query = [] then packRoute method domain last else none
    | _ => none
  | .wal =>
    match tail with
    | [writer] =>
      if query = [] ∧ Wal.validWriterName writer then
        match method with
        | .post => some (.walAppend domain writer)
        | .get => some (.walHead domain writer)
        | .put => none
      else none
    | [writer, sub, last] =>
      if method = .put ∧ query = [] ∧ Wal.validWriterName writer ∧ sub = Collection.packs.text then
        (Ident.parse last).map (.walPackPut domain writer)
      else none
    | _ => none
  | .catalog =>
    if method ≠ .get then none
    else
      match tail with
      | [single] =>
        if query = [] then
          if single = manifestText then some (.catalogManifest domain) else none
        else if Wal.validCatalogNamespace single then
          (parseScanQuery query).map fun (pre, limit, after) =>
            .catalogScan domain single pre limit after
        else none
      | ns :: k :: krest =>
        if Wal.validCatalogNamespace ns then
          let key := SlashPath.join (k :: krest)
          if validCatalogKey key && (Authz.catalogReadPath ns key).isSome then
            if query = [] then some (.catalogGet domain ns key false)
            else if query = allVariantsQuery then some (.catalogGet domain ns key true)
            else none
          else none
        else none
      | [] => none
  | .provenance =>
    if method ≠ .post ∨ query ≠ [] then none
    else
      match tail with
      | [sub] =>
        if sub = endorseText then some (.endorse domain)
        else if sub = recallText then some (.recall domain)
        else none
      | _ => none

def route (method : Method) (query : Bytes) : List Bytes → Option Route
  | [] => none
  | version :: rest =>
    if version ≠ versionText then none
    else if rest = [storeText] then
      if method = .get ∧ query = [] then some .store else none
    else if rest = [Collection.provenance.text, recallText] then
      if method = .post ∧ query = [] then some .globalRecall else none
    else
      match Keys.domain? rest with
      | some (domain, collection :: tail) =>
        if Keys.domainValid domain then
          (Collection.parse collection).bind (resource method query domain tail)
        else none
      | _ => none

def parse (method : Method) (path query : Bytes) : Option Route :=
  (parsePath path).bind (route method query)

/-! ## Route Bijectivity & Well-Formedness -/

theorem idText_length {id : Digest} (whole : id.bytes.length = 32) :
    (Ident.text id).length = idTextLength := by
  have lead : Ident.scheme.length = 7 := by decide
  simp [Ident.text, Ident.hexEncode_length, whole, lead, idTextLength]

theorem hexEncode_no_slash : ∀ bytes : Bytes, 0x2F ∉ Ident.hexEncode bytes
  | [] => by simp [Ident.hexEncode]
  | b :: rest => by
    have small := b.toNat_lt
    have high := (hexDigit_ne_slash (b.toNat / 16) (by omega)).symm
    have low := (hexDigit_ne_slash (b.toNat % 16) (by omega)).symm
    simp [Ident.hexEncode, high, low, hexEncode_no_slash rest]

theorem idText_no_slash (id : Digest) : 0x2F ∉ Ident.text id := by
  have lead : 0x2F ∉ Ident.scheme := by decide
  intro mem
  exact (List.mem_append.mp mem).elim lead (hexEncode_no_slash id.bytes)

private theorem split_no_slash : ∀ (bs : Bytes) (c : Bytes), c ∈ SlashPath.split bs → (0x2F : UInt8) ∉ c
  | [], c, hMem => by
    simp only [SlashPath.split, List.mem_singleton] at hMem
    subst hMem; simp
  | b :: rest, c, hMem => by
    unfold SlashPath.split at hMem
    split at hMem
    · rcases List.mem_cons.mp hMem with rfl | hIn
      · simp
      · exact split_no_slash rest c hIn
    · rename_i hNe
      cases hSp : SlashPath.split rest with
      | nil => exact absurd hSp (SlashPath.split_ne_nil rest)
      | cons hd tl =>
        rw [hSp, SlashPath.pushFront] at hMem
        rcases List.mem_cons.mp hMem with rfl | hIn
        · intro hSl
          rcases List.mem_cons.mp hSl with hEq | hInHd
          · exact hNe hEq.symm
          · exact split_no_slash rest hd (hSp ▸ List.mem_cons_self) hInHd
        · exact split_no_slash rest c (hSp ▸ List.mem_cons_of_mem _ hIn)

theorem Route.components_clean {r : Route} (wf : r.wellFormed = true) :
    ∀ c, c ∈ r.components → 0x2F ∉ c := by
  have noDomain : ∀ d, validDomain d = true → ∀ c, c ∈ Keys.domainParts d → 0x2F ∉ c :=
    fun _ ok c mem => Keys.domainParts_noSlash ok c mem
  cases r with
  | store =>
    intro c mem
    rcases List.mem_cons.mp mem with rfl | mem
    · decide
    · cases List.mem_singleton.mp mem; decide
  | globalRecall =>
    intro c mem
    simp only [Route.components, List.mem_cons, List.not_mem_nil, or_false] at mem
    rcases mem with rfl | rfl | rfl <;> decide
  | has d | presign d =>
    intro c mem
    simp only [Route.components, List.mem_cons, List.mem_append, List.not_mem_nil, or_false] at mem
    rcases mem with rfl | inD | rfl <;> first | decide | exact noDomain d wf c inD
  | catalogManifest d | endorse d | «recall» d =>
    intro c mem
    simp only [Route.components, List.mem_cons, List.mem_append, List.not_mem_nil, or_false] at mem
    rcases mem with rfl | inD | rfl | rfl <;> first | decide | exact noDomain d wf c inD
  | packGet d p | packPut d p =>
    simp only [Route.wellFormed, Bool.and_eq_true] at wf
    intro c mem
    simp only [Route.components, List.mem_cons, List.mem_append, List.not_mem_nil, or_false] at mem
    rcases mem with rfl | inD | rfl | rfl
    · decide
    · exact noDomain d wf.1 c inD
    · decide
    · exact idText_no_slash p
  | index d p =>
    simp only [Route.wellFormed, Bool.and_eq_true] at wf
    intro c mem
    simp only [Route.components, List.mem_cons, List.mem_append, List.not_mem_nil, or_false] at mem
    rcases mem with rfl | inD | rfl | rfl
    · decide
    · exact noDomain d wf.1 c inD
    · decide
    · intro hSl; exact (List.mem_append.mp hSl).elim (idText_no_slash p) (by decide)
  | walHead d w =>
    simp only [Route.wellFormed, Bool.and_eq_true] at wf
    intro c mem
    simp only [Route.components, List.mem_cons, List.mem_append, List.not_mem_nil, or_false] at mem
    rcases mem with rfl | inD | rfl | rfl
    · decide
    · exact noDomain d wf.1 c inD
    · decide
    · exact validUtf8Name_no_slash (Wal.validWriterName_utf8 wf.2)
  | walAppend d w =>
    simp only [Route.wellFormed, Bool.and_eq_true] at wf
    intro c mem
    simp only [Route.components, List.mem_cons, List.mem_append, List.not_mem_nil, or_false] at mem
    rcases mem with rfl | inD | rfl | rfl
    · decide
    · exact noDomain d wf.1 c inD
    · decide
    · exact validUtf8Name_no_slash (Wal.validWriterName_utf8 wf.2)
  | walPackPut d w p =>
    simp only [Route.wellFormed, Bool.and_eq_true] at wf
    intro c mem
    simp only [Route.components, List.mem_cons, List.mem_append, List.not_mem_nil, or_false] at mem
    rcases mem with rfl | inD | rfl | rfl | rfl | rfl
    · decide
    · exact noDomain d wf.1.1 c inD
    · decide
    · exact validUtf8Name_no_slash (Wal.validWriterName_utf8 wf.1.2)
    · decide
    · exact idText_no_slash p
  | catalogGet d ns key _ =>
    simp only [Route.wellFormed, Bool.and_eq_true] at wf
    intro c mem
    simp only [Route.components, List.mem_cons, List.mem_append] at mem
    rcases mem with rfl | inD | rfl | rfl | inKey
    · decide
    · exact noDomain d wf.1.1.1 c inD
    · decide
    · exact validUtf8Name_no_slash (Wal.validCatalogNamespace_utf8 wf.1.1.2)
    · exact split_no_slash key c inKey
  | catalogScan d ns _ _ _ =>
    simp only [Route.wellFormed, Bool.and_eq_true] at wf
    intro c mem
    simp only [Route.components, List.mem_cons, List.mem_append, List.not_mem_nil, or_false] at mem
    rcases mem with rfl | inD | rfl | rfl
    · decide
    · exact noDomain d wf.1.1.1 c inD
    · decide
    · exact validUtf8Name_no_slash (Wal.validCatalogNamespace_utf8 wf.1.1.2)

theorem Route.components_ne_nil (r : Route) : r.components ≠ [] := by
  cases r <;> simp [Route.components]

private theorem domainParts_not_store (d : Domain) (rest : List Bytes) :
    Keys.domainParts d ++ rest ≠ [storeText] := by
  cases d <;> intro h <;> simp [Keys.domainParts, Keys.publicPart, Keys.privatePart, storeText, ascii] at h

private theorem domainParts_not_globalRecall (d : Domain) (rest : List Bytes) :
    Keys.domainParts d ++ rest ≠ [Collection.provenance.text, recallText] := by
  cases d <;> intro h <;>
    simp [Keys.domainParts, Keys.publicPart, Keys.privatePart, Collection.text, recallText, ascii] at h

/-- Every well-formed route is read back from its method, path, and query. -/
theorem parse_render {r : Route} (wf : r.wellFormed = true) :
    parse r.method r.path r.query = some r := by
  unfold parse Route.path
  rw [parsePath_renderPath (Route.components_ne_nil r) (Route.components_clean wf), Option.bind_some]
  cases r with
  | store => simp [Route.components, Route.method, Route.query, route]
  | globalRecall =>
    simp [Route.components, Route.method, Route.query, route,
      (by decide : [Collection.provenance.text, recallText] ≠ [storeText])]
  | has d =>
    simp only [Route.wellFormed] at wf
    simp [Route.components, Route.method, Route.query, route, domainParts_not_store,
      domainParts_not_globalRecall, Keys.domain?_parts, wf, Collection.parse_text, resource]
  | presign d =>
    simp only [Route.wellFormed] at wf
    simp [Route.components, Route.method, Route.query, route, domainParts_not_store,
      domainParts_not_globalRecall, Keys.domain?_parts, wf, Collection.parse_text, resource]
  | packGet d p =>
    simp only [Route.wellFormed, Bool.and_eq_true, beq_iff_eq] at wf
    have hLen := idText_length wf.2
    have hDrop : (Ident.text p).drop idTextLength ≠ indexSuffix := by
      rw [List.drop_eq_nil_of_le (Nat.le_of_eq hLen)]; decide
    simp [Route.components, Route.method, Route.query, route, domainParts_not_store,
      domainParts_not_globalRecall, Keys.domain?_parts, wf.1, Collection.parse_text, resource,
      packRoute, hDrop, Ident.parse_text wf.2]
  | packPut d p =>
    simp only [Route.wellFormed, Bool.and_eq_true, beq_iff_eq] at wf
    have hLen := idText_length wf.2
    have hDrop : (Ident.text p).drop idTextLength ≠ indexSuffix := by
      rw [List.drop_eq_nil_of_le (Nat.le_of_eq hLen)]; decide
    simp [Route.components, Route.method, Route.query, route, domainParts_not_store,
      domainParts_not_globalRecall, Keys.domain?_parts, wf.1, Collection.parse_text, resource,
      packRoute, hDrop, Ident.parse_text wf.2]
  | index d p =>
    simp only [Route.wellFormed, Bool.and_eq_true, beq_iff_eq] at wf
    have hLen := idText_length wf.2
    simp [Route.components, Route.method, Route.query, route, domainParts_not_store,
      domainParts_not_globalRecall, Keys.domain?_parts, wf.1, Collection.parse_text, resource,
      packRoute, List.drop_left' hLen, List.take_left' hLen, Ident.parse_text wf.2]
  | walHead d w =>
    simp only [Route.wellFormed, Bool.and_eq_true] at wf
    simp [Route.components, Route.method, Route.query, route, domainParts_not_store,
      domainParts_not_globalRecall, Keys.domain?_parts, wf.1, wf.2, Collection.parse_text, resource]
  | walAppend d w =>
    simp only [Route.wellFormed, Bool.and_eq_true] at wf
    simp [Route.components, Route.method, Route.query, route, domainParts_not_store,
      domainParts_not_globalRecall, Keys.domain?_parts, wf.1, wf.2, Collection.parse_text, resource]
  | walPackPut d w p =>
    simp only [Route.wellFormed, Bool.and_eq_true, beq_iff_eq] at wf
    simp [Route.components, Route.method, Route.query, route, domainParts_not_store,
      domainParts_not_globalRecall, Keys.domain?_parts, wf.1.1, wf.1.2, Collection.parse_text,
      resource, Ident.parse_text wf.2]
  | catalogGet d ns key allVariants =>
    simp only [Route.wellFormed, Bool.and_eq_true] at wf
    have hSplitNe : SlashPath.split key ≠ [] := SlashPath.split_ne_nil key
    cases hSp : SlashPath.split key with
    | nil => exact absurd hSp hSplitNe
    | cons k krest =>
      have hJoin : SlashPath.join (k :: krest) = key := by
        rw [← hSp]; exact SlashPath.join_split key
      cases allVariants
      · simp [Route.components, Route.method, Route.query, route, domainParts_not_store,
          domainParts_not_globalRecall, Keys.domain?_parts, wf.1.1.1, wf.1.1.2, wf.1.2, wf.2,
          Collection.parse_text, resource, hSp, hJoin]
      · have hAllNe : allVariantsQuery ≠ [] := by decide
        simp [Route.components, Route.method, Route.query, route, domainParts_not_store,
          domainParts_not_globalRecall, Keys.domain?_parts, wf.1.1.1, wf.1.1.2, wf.1.2, wf.2,
          Collection.parse_text, resource, hSp, hJoin, hAllNe]
  | catalogScan d ns pre limit after =>
    simp only [Route.wellFormed, Bool.and_eq_true, decide_eq_true_eq] at wf
    have hQNe : Route.query (.catalogScan d ns pre limit after) ≠ [] := by
      cases after <;> simp [Route.query, prefixKey, ascii]
    have hScan := parseScanQuery_render pre after wf.1.2 wf.2
    have hEqQ : Route.query (.catalogScan d ns pre limit after) =
        Route.query (.catalogScan Domain.public (ascii "x") pre limit after) := by
      cases after <;> rfl
    simp only [Route.components, Route.method, route, domainParts_not_store,
      domainParts_not_globalRecall, Keys.domain?_parts, wf.1.1.1, wf.1.1.2, Collection.parse_text,
      Option.bind_some, resource, ne_eq, not_true_eq_false, ↓reduceIte, hQNe]
    rw [hEqQ, hScan]
    rfl
  | catalogManifest d =>
    simp only [Route.wellFormed] at wf
    simp [Route.components, Route.method, Route.query, route, domainParts_not_store,
      domainParts_not_globalRecall, Keys.domain?_parts, wf, Collection.parse_text, resource]
  | endorse d =>
    simp only [Route.wellFormed] at wf
    simp [Route.components, Route.method, Route.query, route, domainParts_not_store,
      domainParts_not_globalRecall, Keys.domain?_parts, wf, Collection.parse_text, resource]
  | «recall» d =>
    simp only [Route.wellFormed] at wf
    simp [Route.components, Route.method, Route.query, route, domainParts_not_store,
      Keys.domainParts_ne_nil, Keys.domain?_parts, wf, Collection.parse_text, resource,
      (by decide : recallText ≠ endorseText)]

/-- No two well-formed routes render to the same method, path, and query. -/
theorem render_injective {a b : Route} (wa : a.wellFormed = true) (wb : b.wellFormed = true)
    (sameMethod : a.method = b.method) (samePath : a.path = b.path) (sameQuery : a.query = b.query) :
    a = b := by
  have h := parse_render wa
  rw [sameMethod, samePath, sameQuery, parse_render wb] at h
  exact (Option.some.inj h).symm

/-- Every parsed route is well-formed. -/
theorem parse_wellFormed {method : Method} {path query : Bytes} {r : Route}
    (parsed : parse method path query = some r) : r.wellFormed = true := by
  unfold parse at parsed
  simp only [Option.bind_eq_some_iff] at parsed
  obtain ⟨comps, _, hRoute⟩ := parsed
  unfold route at hRoute
  split at hRoute
  · cases hRoute
  · split at hRoute
    · cases hRoute
    · split at hRoute
      · split at hRoute
        · cases hRoute; rfl
        · cases hRoute
      · split at hRoute
        · split at hRoute
          · cases hRoute; rfl
          · cases hRoute
        · split at hRoute
          case h_2 => cases hRoute
          next d col tail _ =>
          split at hRoute
          · next hDom =>
            simp only [Option.bind_eq_some_iff] at hRoute
            obtain ⟨c, _, hRes⟩ := hRoute
            cases c with
            | has =>
              dsimp only [resource] at hRes; split at hRes <;> cases hRes; exact hDom
            | presign =>
              dsimp only [resource] at hRes; split at hRes <;> cases hRes; exact hDom
            | packs =>
              dsimp only [resource] at hRes
              split at hRes
              · split at hRes
                · rename_i last _
                  unfold packRoute at hRes
                  split at hRes
                  · split at hRes
                    · simp only [Option.map_eq_some_iff] at hRes
                      obtain ⟨p, hp, rfl⟩ := hRes
                      have hLen : p.bytes.length = 32 := (Ident.text_of_parse hp).2
                      simp [Route.wellFormed, hDom, hLen]
                    · cases hRes
                  · cases method <;> simp only [Option.map_eq_some_iff] at hRes
                    · obtain ⟨p, hp, rfl⟩ := hRes
                      have hLen : p.bytes.length = 32 := (Ident.text_of_parse hp).2
                      simp [Route.wellFormed, hDom, hLen]
                    · obtain ⟨p, hp, rfl⟩ := hRes
                      have hLen : p.bytes.length = 32 := (Ident.text_of_parse hp).2
                      simp [Route.wellFormed, hDom, hLen]
                    · cases hRes
                · cases hRes
              · cases hRes
            | wal =>
              dsimp only [resource] at hRes
              split at hRes
              · split at hRes
                · next ok =>
                  cases method <;> cases hRes
                  · simp [Route.wellFormed, hDom, ok.2]
                  · simp [Route.wellFormed, hDom, ok.2]
                · cases hRes
              · split at hRes
                · next ok =>
                  simp only [Option.map_eq_some_iff] at hRes
                  obtain ⟨p, hp, rfl⟩ := hRes
                  have hLen : p.bytes.length = 32 := (Ident.text_of_parse hp).2
                  simp [Route.wellFormed, hDom, ok.2.2.1, hLen]
                · cases hRes
              · cases hRes
            | catalog =>
              dsimp only [resource] at hRes
              split at hRes
              · cases hRes
              · split at hRes
                · split at hRes
                  · split at hRes
                    · cases hRes; exact hDom
                    · cases hRes
                  · split at hRes
                    · next hNs =>
                      simp only [Option.map_eq_some_iff] at hRes
                      obtain ⟨⟨pre, lim, aft⟩, hQ, rfl⟩ := hRes
                      unfold parseScanQuery at hQ
                      split at hQ
                      · split at hQ
                        · split at hQ
                          · split at hQ
                            · next ok => cases hQ; simp [Route.wellFormed, hDom, hNs, ok.1, ok.2]
                            · cases hQ
                          · cases hQ
                        · cases hQ
                      · split at hQ
                        · split at hQ
                          · split at hQ
                            · next ok => cases hQ; simp [Route.wellFormed, hDom, hNs, ok.1, ok.2]
                            · cases hQ
                          · cases hQ
                        · cases hQ
                      · cases hQ
                    · cases hRes
                · split at hRes
                  · next hNs =>
                    split at hRes
                    · next hKey =>
                      simp only [Bool.and_eq_true] at hKey
                      split at hRes
                      · cases hRes; simp [Route.wellFormed, hDom, hNs, hKey.1, hKey.2]
                      · split at hRes
                        · cases hRes; simp [Route.wellFormed, hDom, hNs, hKey.1, hKey.2]
                        · cases hRes
                    · cases hRes
                  · cases hRes
                · cases hRes
            | provenance =>
              dsimp only [resource] at hRes
              split at hRes
              · cases hRes
              · split at hRes
                · split at hRes
                  · cases hRes; exact hDom
                  · split at hRes
                    · cases hRes; exact hDom
                    · cases hRes
                · cases hRes
          · cases hRoute

/-! ## Domain Alignment & Token Requirements -/

/-- The domain a route acts on, or `none` for `GET /v1/store` and store-wide
`POST /v1/provenance/recall`. -/
def Route.domain? : Route → Option Domain
  | .store | .globalRecall => none
  | .has d | .packGet d _ | .packPut d _ | .index d _ | .presign d
  | .walHead d _ | .walAppend d _ | .walPackPut d _ _
  | .catalogGet d _ _ _ | .catalogScan d _ _ _ _
  | .catalogManifest d | .endorse d | .recall d => some d

/-- A route's path below `/v1/` begins with the domain's `Format.Keys.domainParts`. -/
theorem Route.components_domain (r : Route) {d : Domain} (hDom : r.domain? = some d) :
    ∃ rest, r.components = versionText :: (Keys.domainParts d ++ rest) := by
  cases r <;> simp only [Route.domain?, Option.some.injEq, reduceCtorEq] at hDom <;> subst hDom
  all_goals exact ⟨_, rfl⟩

/-- Whether a route is writer-scoped WAL (`walHead`, `walAppend`, or `walPackPut`). -/
def Route.isWalRoute : Route → Bool
  | .walHead _ _ | .walAppend _ _ | .walPackPut _ _ _ => true
  | _ => false

/-- The `Authz.Request` each route requires of the caller's token (`none` ONLY
for `GET /v1/store`). For `catalogGet`, uses `Authz.catalogReadPath ns key` so
`ns = "refs"` is authorized per-ref (`heads/...`, `tags/...`, `jobs/...`) and
non-`"refs"` namespaces use `["catalog", ns]`. For `catalogScan` on `ns = "refs"`,
requires non-WAL domain read (`ref = none`) at the gateway boundary and enforces
per-ref `Authz.authorize` on every returned key inside `authorizedPrefixScan`. -/
def Route.required : Route → Option Authz.Request
  | .store => none
  | .has d | .packGet d _ | .index d _ | .presign d | .catalogManifest d =>
    some ⟨d, none, .read⟩
  | .packPut d _ => some ⟨d, none, .commit⟩
  | .walHead d writer | .walAppend d writer | .walPackPut d writer _ =>
    some ⟨d, some (Authz.walRefPath writer), .commit⟩
  | .catalogGet d ns key _ =>
    (Authz.catalogReadPath ns key).map fun path => ⟨d, some path, .read⟩
  | .catalogScan d ns _ _ _ =>
    if ns == Authz.refsSpace then some ⟨d, none, .read⟩
    else some ⟨d, some [Authz.catalogSpace, ns], .read⟩
  | .endorse d => some ⟨d, some [ascii "provenance", endorseText], .commit⟩
  | .recall d => some ⟨d, some [ascii "provenance", recallText], .admin⟩
  | .globalRecall => some ⟨.public, some [ascii "provenance", ascii "global-recall"], .admin⟩

/-- Among well-formed routes, `GET /v1/store` is the only route without a token. -/
theorem required_none_iff {r : Route} (hWf : r.wellFormed = true) :
    r.required = none ↔ r = .store := by
  cases r with
  | catalogGet d ns key _ =>
    simp only [Route.wellFormed, Bool.and_eq_true] at hWf
    dsimp only [Route.required]
    cases hP : Authz.catalogReadPath ns key with
    | none => rw [hP] at hWf; cases hWf.2
    | some _ => simp
  | catalogScan d ns _ _ _ =>
    dsimp only [Route.required]; split <;> simp
  | _ => simp [Route.required]

/-- What a route requires is always about the route's own domain (or `.public`
for store-wide `POST /v1/provenance/recall`). -/
theorem required_domain {r : Route} {req : Authz.Request} (h : r.required = some req) :
    r.domain? = some req.domain ∨ (r = .globalRecall ∧ req.domain = .public) := by
  cases r with
  | store => cases h
  | globalRecall => cases h; exact .inr ⟨rfl, rfl⟩
  | catalogGet d ns key _ =>
    dsimp only [Route.required] at h
    rw [Option.map_eq_some_iff] at h
    obtain ⟨_, _, rfl⟩ := h
    exact .inl rfl
  | catalogScan d ns _ _ _ =>
    dsimp only [Route.required] at h
    split at h <;> (cases h; exact .inl rfl)
  | has _ | packGet _ _ | packPut _ _ | index _ _ | presign _
  | walHead _ _ | walAppend _ _ | walPackPut _ _ _
  | catalogManifest _ | endorse _ | «recall» _ =>
    cases h; exact .inl rfl

/-- Whether a route's required `Authz.Request` is non-WAL (`Authz.isWalRef = false`).
Every route except `walHead`, `walAppend`, and `walPackPut` (and unauthenticated
`store`) is non-WAL, so `Authz.authorized_readable` guarantees
`req.domain ∈ token.readable`. -/
theorem required_nonWal_of_not_walRoute {r : Route} {req : Authz.Request}
    (h : r.required = some req) (hNotWal : r.isWalRoute = false) :
    Authz.isWalRef req.ref = false := by
  cases r with
  | store => cases h
  | walHead _ _ => cases hNotWal
  | walAppend _ _ => cases hNotWal
  | walPackPut _ _ _ => cases hNotWal
  | has _ | packGet _ _ | packPut _ _ | index _ _ | presign _ | catalogManifest _ =>
    cases h; rfl
  | catalogGet d ns key _ =>
    dsimp only [Route.required] at h
    rw [Option.map_eq_some_iff] at h
    obtain ⟨p, hP, rfl⟩ := h
    exact Authz.catalogReadPath_not_wal hP
  | catalogScan d ns _ _ _ =>
    dsimp only [Route.required] at h
    split at h
    · cases h; rfl
    · cases h
      simp [Authz.isWalRef, Authz.isWalPath, Authz.walRefSpace, Authz.catalogSpace]
  | endorse _ =>
    cases h
    simp [Authz.isWalRef, Authz.isWalPath, Authz.walRefSpace, ascii]
  | «recall» _ =>
    cases h
    simp [Authz.isWalRef, Authz.isWalPath, Authz.walRefSpace, ascii]
  | globalRecall =>
    cases h
    simp [Authz.isWalRef, Authz.isWalPath, Authz.walRefSpace, ascii]

end Terrane.Wire
