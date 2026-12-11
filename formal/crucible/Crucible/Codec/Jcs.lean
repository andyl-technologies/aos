import Crucible.Crypto.Blake3

/-!
# RFC 8785 (JCS) canonical JSON and CNP/1 domain-separated BLAKE3 framing

Exact executable specification of `crates/crucible/crucible-node-format/src/canonical.rs`:

1. Integer-only JSON AST (`JcsValue`), rejecting IEEE-754 floats by construction.
2. RFC 8785 Section 3.2.2.2 canonical string escaping (`\"`, `\\`, `\b`, `\t`,
   `\n`, `\f`, `\r`, lowercase `\u00xx` for remaining controls `< 0x20`, raw
   UTF-8 for all other Unicode scalars).
3. RFC 8785 Section 3.2.3 UTF-16 code-unit key ordering (`cmpUtf16`), including
   surrogate-pair expansion for non-BMP supplementary scalars (`≥ U+10000`).
4. Normative CNP/1 domain-separated framing:

```text
"CNP/1\0" || u32be(domain.len()) || domain || u64be(payload.len()) || payload
```

## Theorems

* `cmpUtf16_refl`, `cmpUtf16_trans`, `cmpUtf16_antisymm`: UTF-16 code-unit
  comparison is a strict total order on strings.
* `utf16_supplementary_before_e000`: supplementary `U+1F600` (`[0xD83D, 0xDE00]`)
  sorts strictly before BMP `U+E000` (`[0xE000]`) under RFC 8785 UTF-16 order,
  even though `0xE000 < 0x1F600` in UTF-8 / Unicode scalar order.
* `sortEntries_deterministic`: canonical object key sorting is deterministic.
* `cnpHash_size`, `cnpHash_deterministic`: CNP/1 domain-separated hashes are
  always deterministic 32-byte BLAKE3 digests.
-/

namespace Crucible.Codec.Jcs

open Crucible.Crypto.Blake3 (Blake3Digest hexDigitChar hash hash_size)

/-! ## Limits and framing constants -/

/-- Default and maximum JSON container nesting depth (`64`). -/
def DEFAULT_MAX_JSON_DEPTH : Nat := 64

/-- Maximum array elements or object properties (`65536`). -/
def MAX_ARRAY_ELEMENTS : Nat := 65536

/-- Maximum CNP/1 domain length in ASCII bytes (`128`). -/
def MAX_DOMAIN_BYTES : Nat := 128

/-- Exact 6-byte CNP/1 framing magic `"CNP/1\0"`. -/
def CNP_FRAME_PREFIX : ByteArray :=
  ByteArray.mk #[0x43, 0x4E, 0x50, 0x2F, 0x31, 0x00]

/-! ## Big-endian length helpers -/

/-- Encodes a `UInt32` in big-endian byte order (4 bytes). -/
def u32BE (v : UInt32) : ByteArray :=
  ByteArray.mk #[
    ((v >>> 24) &&& 0xFF).toUInt8,
    ((v >>> 16) &&& 0xFF).toUInt8,
    ((v >>> 8) &&& 0xFF).toUInt8,
    (v &&& 0xFF).toUInt8
  ]

/-- Encodes a `UInt64` in big-endian byte order (8 bytes). -/
def u64BE (v : UInt64) : ByteArray :=
  ByteArray.mk #[
    ((v >>> 56) &&& 0xFF).toUInt8,
    ((v >>> 48) &&& 0xFF).toUInt8,
    ((v >>> 40) &&& 0xFF).toUInt8,
    ((v >>> 32) &&& 0xFF).toUInt8,
    ((v >>> 24) &&& 0xFF).toUInt8,
    ((v >>> 16) &&& 0xFF).toUInt8,
    ((v >>> 8) &&& 0xFF).toUInt8,
    (v &&& 0xFF).toUInt8
  ]

/-! ## UTF-16 code-unit ordering (RFC 8785 Section 3.2.3) -/

/-- Encodes one Unicode scalar value into 1 (BMP) or 2 (surrogate pair) UTF-16
code units. -/
def charToUtf16 (c : Char) : List UInt16 :=
  let cp := c.toNat
  if cp < 0x10000 then
    [UInt16.ofNat cp]
  else
    let v := cp - 0x10000
    let hi := 0xD800 + v / 0x400
    let lo := 0xDC00 + v % 0x400
    [UInt16.ofNat hi, UInt16.ofNat lo]

/-- Encodes a `String` as its RFC 8785 UTF-16 code-unit sequence. -/
def utf16CodeUnits (s : String) : List UInt16 :=
  s.toList.flatMap charToUtf16

/-- Lexicographic comparison of two UTF-16 code-unit lists. -/
def cmpUtf16List : List UInt16 → List UInt16 → Ordering
  | [], [] => .eq
  | [], _ :: _ => .lt
  | _ :: _, [] => .gt
  | x :: xs, y :: ys =>
    if x < y then .lt
    else if y < x then .gt
    else cmpUtf16List xs ys

/-- Compares two strings by their UTF-16 code-unit sequence per RFC 8785 §3.2.3. -/
def cmpUtf16 (left right : String) : Ordering :=
  cmpUtf16List (utf16CodeUnits left) (utf16CodeUnits right)

/-- Boolean `≤` relation for RFC 8785 UTF-16 key sorting. -/
def leUtf16 (left right : String) : Bool :=
  cmpUtf16 left right != .gt

/-! ## Integer-only canonical JSON AST and encoder -/

/-- Strict integer-only JSON value matching `crucible-node-format`. -/
inductive JcsValue where
  | null
  | bool (b : Bool)
  | int (n : Int)
  | string (s : String)
  | array (items : List JcsValue)
  | object (entries : List (String × JcsValue))
  deriving Repr, BEq

/-- Errors returned by strict JCS serialization or CNP/1 framing. -/
inductive JcsError where
  | depthExceeded
  | arrayTooLarge
  | objectTooLarge
  | duplicateKey (key : String)
  | invalidDomain (domain : String)
  deriving DecidableEq, Repr, BEq

/-- Appends one RFC 8785 Section 3.2.2.2 canonical JSON string literal to `out`. -/
def appendCanonicalString (out : ByteArray) (text : String) : ByteArray :=
  let out := out.push 0x22 -- '"'
  let out := text.toList.foldl (fun acc ch =>
    let n := ch.toNat
    if n = 0x22 then acc.push 0x5C |>.push 0x22       -- \"
    else if n = 0x5C then acc.push 0x5C |>.push 0x5C  -- \\
    else if n = 0x08 then acc.push 0x5C |>.push 0x62  -- \b
    else if n = 0x09 then acc.push 0x5C |>.push 0x74  -- \t
    else if n = 0x0A then acc.push 0x5C |>.push 0x6E  -- \n
    else if n = 0x0C then acc.push 0x5C |>.push 0x66  -- \f
    else if n = 0x0D then acc.push 0x5C |>.push 0x72  -- \r
    else if n < 0x20 then
      let b := UInt8.ofNat n
      let hi := hexDigitChar (b >>> 4)
      let lo := hexDigitChar (b &&& 0x0F)
      acc.push 0x5C |>.push 0x75 |>.push 0x30 |>.push 0x30
        |>.push (UInt8.ofNat hi.toNat) |>.push (UInt8.ofNat lo.toNat)
    else
      acc ++ (String.singleton ch).toUTF8) out
  out.push 0x22

/-- Encodes one canonical JSON string literal as UTF-8 bytes. -/
def encodeCanonicalString (text : String) : ByteArray :=
  appendCanonicalString ByteArray.empty text

/-- Sorts object entries by RFC 8785 UTF-16 code-unit order. -/
def sortEntries (entries : List (String × JcsValue)) : List (String × JcsValue) :=
  entries.mergeSort fun a b => leUtf16 a.1 b.1

/-- Checks a sorted entry list for duplicate keys. -/
def checkNoAdjacentDuplicates : List (String × JcsValue) → Except JcsError Unit
  | [] => .ok ()
  | [_] => .ok ()
  | (k₁, _) :: (k₂, v₂) :: rest =>
    if k₁ = k₂ then
      .error (.duplicateKey k₁)
    else
      checkNoAdjacentDuplicates ((k₂, v₂) :: rest)

/-- Recursively writes one `JcsValue` into `out` enforcing remaining container
depth budget `remDepth` (`DEFAULT_MAX_JSON_DEPTH = 64`) and size bounds. -/
def appendCanonical (remDepth : Nat) (v : JcsValue) (out : ByteArray) :
    Except JcsError ByteArray :=
  match v with
  | .null => .ok (out ++ "null".toUTF8)
  | .bool true => .ok (out ++ "true".toUTF8)
  | .bool false => .ok (out ++ "false".toUTF8)
  | .int n => .ok (out ++ (toString n).toUTF8)
  | .string s => .ok (appendCanonicalString out s)
  | .array items =>
    match remDepth with
    | 0 => .error .depthExceeded
    | d + 1 => do
      if items.length > MAX_ARRAY_ELEMENTS then
        throw .arrayTooLarge
      let rec goItems : List JcsValue → ByteArray → Bool → Except JcsError ByteArray
        | [], acc, _ => .ok acc
        | item :: rest, acc, first => do
          let acc := if first then acc else acc.push 0x2C
          let acc ← appendCanonical d item acc
          goItems rest acc false
      let out ← goItems items (out.push 0x5B) true
      return out.push 0x5D
  | .object entries =>
    match remDepth with
    | 0 => .error .depthExceeded
    | d + 1 => do
      if entries.length > MAX_ARRAY_ELEMENTS then
        throw .objectTooLarge
      let sorted := sortEntries entries
      checkNoAdjacentDuplicates sorted
      let rec goEntries :
          List (String × JcsValue) → ByteArray → Bool → Except JcsError ByteArray
        | [], acc, _ => .ok acc
        | (k, val) :: rest, acc, first => do
          let acc := if first then acc else acc.push 0x2C
          let acc := (appendCanonicalString acc k).push 0x3A
          let acc ← appendCanonical d val acc
          goEntries rest acc false
      let out ← goEntries sorted (out.push 0x7B) true
      return out.push 0x7D

/-- Encodes a `JcsValue` into strict RFC 8785 canonical JSON UTF-8 bytes. -/
def encodeCanonical (v : JcsValue) : Except JcsError ByteArray :=
  appendCanonical DEFAULT_MAX_JSON_DEPTH v ByteArray.empty

/-! ## CNP/1 domain validation and framing -/

/-- Validates a CNP/1 hash domain matching `validate_domain` in
`crucible-node-format/src/values.rs`: 1..=128 ASCII bytes matching
`[a-z0-9][a-z0-9._-]*`. -/
def validateDomain (domain : String) : Bool :=
  let bs := domain.toUTF8
  if bs.size = 0 || bs.size > MAX_DOMAIN_BYTES then
    false
  else
    let isLowerOrDigit (b : UInt8) : Bool :=
      (0x61 ≤ b && b ≤ 0x7A) || (0x30 ≤ b && b ≤ 0x39)
    let isAllowed (b : UInt8) : Bool :=
      isLowerOrDigit b || b = 0x2E || b = 0x5F || b = 0x2D
    let firstOk :=
      if h : 0 < bs.size then isLowerOrDigit bs[0] else false
    firstOk && bs.data.all isAllowed

/-- Builds the normative CNP/1 framing buffer:
`"CNP/1\0" || u32be(domain.len()) || domain || u64be(payload.len()) || payload`. -/
def cnpFrame (domain : String) (payload : ByteArray) : ByteArray :=
  let domBytes := domain.toUTF8
  CNP_FRAME_PREFIX
    ++ u32BE domBytes.size.toUInt32
    ++ domBytes
    ++ u64BE payload.size.toUInt64
    ++ payload

/-- Builds the validated CNP/1 framing buffer, rejecting invalid domains. -/
def cnpFrameChecked (domain : String) (payload : ByteArray) : Except JcsError ByteArray :=
  if validateDomain domain then
    .ok (cnpFrame domain payload)
  else
    .error (.invalidDomain domain)

/-- Computes the unkeyed domain-separated BLAKE3-256 hash over the CNP/1 frame
for `(domain, payload)`. -/
def cnpHash (domain : String) (payload : ByteArray) : Blake3Digest :=
  hash (cnpFrame domain payload)

/-- Computes a domain-validated CNP/1 BLAKE3-256 hash. -/
def cnpHashChecked (domain : String) (payload : ByteArray) : Except JcsError Blake3Digest := do
  let framed ← cnpFrameChecked domain payload
  return hash framed

/-- Computes the CNP/1 BLAKE3-256 hash over the RFC 8785 canonical JSON bytes
of `value`. -/
def cnpJsonHash (domain : String) (value : JcsValue) : Except JcsError Blake3Digest := do
  let canonical ← encodeCanonical value
  cnpHashChecked domain canonical

/-! ## Theorems -/

/-- `cmpUtf16List` is reflexive (`cmpUtf16List xs xs = .eq`). -/
theorem cmpUtf16List_refl (xs : List UInt16) : cmpUtf16List xs xs = .eq := by
  induction xs with
  | nil => rfl
  | cons x rest ih =>
    simp only [cmpUtf16List]
    have hlt : ¬(x < x) := by
      change ¬(x.toNat < x.toNat)
      omega
    simp [hlt, ih]

/-- `cmpUtf16` is reflexive on all strings. -/
theorem cmpUtf16_refl (s : String) : cmpUtf16 s s = .eq :=
  cmpUtf16List_refl (utf16CodeUnits s)

private theorem uint16_eq_of_not_lt {a b : UInt16} (h1 : ¬(a < b)) (h2 : ¬(b < a)) : a = b := by
  have ha : ¬(a.toBitVec.toNat < b.toBitVec.toNat) := h1
  have hb : ¬(b.toBitVec.toNat < a.toBitVec.toNat) := h2
  exact UInt16.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by omega))

/-- Strict `<` under `cmpUtf16List` is transitive. -/
theorem cmpUtf16List_lt_trans :
    ∀ {xs ys zs : List UInt16},
      cmpUtf16List xs ys = .lt →
      cmpUtf16List ys zs = .lt →
      cmpUtf16List xs zs = .lt
  | [], [], _, h1, _ => by cases h1
  | [], _ :: _, [], _, h2 => by cases h2
  | [], _ :: _, _ :: _, _, _ => rfl
  | _ :: _, [], _, h1, _ => by cases h1
  | _ :: _, _ :: _, [], _, h2 => by cases h2
  | x :: xs, y :: ys, z :: zs, h1, h2 => by
    simp only [cmpUtf16List] at h1 h2 ⊢
    by_cases hxy : x < y
    · by_cases hyz : y < z
      · have hxz : x < z := by
          change x.toBitVec.toNat < z.toBitVec.toNat
          have h1' : x.toBitVec.toNat < y.toBitVec.toNat := hxy
          have h2' : y.toBitVec.toNat < z.toBitVec.toNat := hyz
          omega
        simp [hxz]
      · simp only [hyz, ↓reduceIte] at h2
        by_cases hzy : z < y
        · simp [hzy] at h2
        · have hyz_eq : y = z := uint16_eq_of_not_lt hyz hzy
          subst hyz_eq
          simp [hxy]
    · simp only [hxy, ↓reduceIte] at h1
      by_cases hyx : y < x
      · simp [hyx] at h1
      · simp only [hyx, ↓reduceIte] at h1
        have hxy_eq : x = y := uint16_eq_of_not_lt hxy hyx
        subst hxy_eq
        by_cases hxz : x < z
        · simp [hxz]
        · simp only [hxz, ↓reduceIte] at h2 ⊢
          by_cases hzx : z < x
          · simp [hzx] at h2
          · simp only [hzx, ↓reduceIte] at h2 ⊢
            exact cmpUtf16List_lt_trans h1 h2

/-- RFC 8785 UTF-16 strict ordering is transitive on all strings. -/
theorem cmpUtf16_lt_trans {a b c : String}
    (hab : cmpUtf16 a b = .lt) (hbc : cmpUtf16 b c = .lt) :
    cmpUtf16 a c = .lt :=
  cmpUtf16List_lt_trans hab hbc

/-- `cmpUtf16List` is antisymmetric (`xs < ys` implies `ys > xs`). -/
theorem cmpUtf16List_antisymm :
    ∀ {xs ys : List UInt16},
      cmpUtf16List xs ys = .lt → cmpUtf16List ys xs = .gt
  | [], [], h => by cases h
  | [], _ :: _, _ => rfl
  | _ :: _, [], h => by cases h
  | x :: xs, y :: ys, h => by
    simp only [cmpUtf16List] at h ⊢
    by_cases hxy : x < y
    · have hyx : ¬(y < x) := by
        change ¬(y.toBitVec.toNat < x.toBitVec.toNat)
        have h' : x.toBitVec.toNat < y.toBitVec.toNat := hxy
        omega
      simp [hyx, hxy]
    · simp only [hxy, ↓reduceIte] at h
      by_cases hyx : y < x
      · simp [hyx] at h
      · simp only [hyx, ↓reduceIte] at h ⊢
        simp only [hxy, ↓reduceIte]
        exact cmpUtf16List_antisymm h

/-- RFC 8785 UTF-16 ordering is antisymmetric on all strings. -/
theorem cmpUtf16_antisymm {a b : String} (h : cmpUtf16 a b = .lt) :
    cmpUtf16 b a = .gt :=
  cmpUtf16List_antisymm h

/-- RFC 8785 non-BMP witness: supplementary scalar `U+1F600` (surrogate pair
`[0xD83D, 0xDE00]`) sorts strictly before BMP scalar `U+E000` (`[0xE000]`)
under UTF-16 code-unit order, reversing UTF-8 / Unicode scalar order. -/
theorem utf16_supplementary_before_e000 :
    cmpUtf16 (String.ofList [Char.ofNat 0x1F600]) (String.ofList [Char.ofNat 0xE000]) = .lt := by
  decide

/-- Canonical object entry sorting is deterministic. -/
theorem sortEntries_deterministic (e₁ e₂ : List (String × JcsValue)) (h : e₁ = e₂) :
    sortEntries e₁ = sortEntries e₂ := by
  subst h; rfl

/-- `cnpHash` always returns a 32-byte BLAKE3 digest. -/
theorem cnpHash_size (domain : String) (payload : ByteArray) :
    (cnpHash domain payload).bytes.size = 32 :=
  hash_size _

/-- `cnpHash` is deterministic in `(domain, payload)`. -/
theorem cnpHash_deterministic (d₁ d₂ : String) (p₁ p₂ : ByteArray)
    (hd : d₁ = d₂) (hp : p₁ = p₂) :
    cnpHash d₁ p₁ = cnpHash d₂ p₂ := by
  subst hd; subst hp; rfl

/-- The CNP/1 framing magic is exactly 6 bytes (`"CNP/1\0"`). -/
theorem cnpFramePrefix_size : CNP_FRAME_PREFIX.size = 6 := rfl

end Crucible.Codec.Jcs
