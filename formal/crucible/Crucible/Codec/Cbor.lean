/-!
# Deterministic CBOR encoder and strict decoder (RFC 8949 / `ciborium`)

Pure Lean 4 executable specification of the deterministic CBOR subset used by
Crucible wire codecs (`ciborium::ser::into_writer` and `ciborium::de::from_reader`,
such as `RunJournal` `SegmentWire`, checkpoint manifests, and device snapshots).

## Wire conventions

* Major type 0 (`uint`): unsigned 64-bit integer with shortest-length header.
* Major type 1 (`nint`): negative integer `-1 - negArg` with shortest-length header.
* Major type 2 (`bytes`): definite-length byte string.
* Major type 3 (`text`): definite-length UTF-8 text string.
* Major type 4 (`array`): definite-length sequence of `CborValue` items.
* Major type 5 (`map`): definite-length `(key, value)` sequence **preserving
  insertion order** so Rust struct serialization order (e.g. `SegmentWire`
  `schema_version`, `first_sequence`, `entries`) matches byte-for-byte.
* Major type 6 (`tag`): semantic tag `(tagNum, content)`, including RFC 8949
  Tag 2 (`0xC2`) positive bignums for unsigned integers `≥ 2^64` (`u128`).
* Major type 7: `bool false` (`0xF4`), `bool true` (`0xF5`), `null` (`0xF6`).

The decoder rejects truncated input, trailing bytes, non-minimal integer
arguments, indefinite-length encodings, invalid UTF-8 text strings, and
unsupported major types or simple values.

## Theorems

* `encode_uint_header`, `encode_nint_header`: integer values encode directly as
  major-type 0 / 1 minimal headers.
* `encodeHeader_size_small`, `encodeHeader_size_u8`, `encodeHeader_size_u16`,
  `encodeHeader_size_u32`, `encodeHeader_size_u64`: exact minimal header lengths
  across every RFC 8949 threshold.
* `encode_ofNat_small`, `encode_ofNat_bignum_2_64`,
  `encode_ofNat_bignum_no_truncation`, `decode_encode_bignum_2_64`: RFC 8949
  Tag 2 positive bignum encoding for integers `≥ 2^64` without 64-bit truncation.
* `encode_bool_false`, `encode_bool_true`, `encode_null`: exact simple-value bytes.
* `decode_encode_bool`, `decode_encode_null`: exact round-trip theorems.
* `encode_deterministic`: pure functional determinism.
-/

namespace Crucible.Codec.Cbor

/-! ## CBOR AST and errors -/

/-- Deterministic CBOR value covering the Crucible / `ciborium` wire subset. -/
inductive CborValue where
  /-- Major type 0: unsigned integer `0 .. 2^64 - 1`. -/
  | uint (n : UInt64)
  /-- Major type 1: negative integer `-1 - negArg` (`-2^64 .. -1`). -/
  | nint (negArg : UInt64)
  /-- Major type 2: definite-length byte string. -/
  | bytes (bs : ByteArray)
  /-- Major type 3: definite-length UTF-8 text string. -/
  | text (s : String)
  /-- Major type 4: definite-length array. -/
  | array (items : List CborValue)
  /-- Major type 5: definite-length map preserving exact entry insertion order. -/
  | map (entries : List (CborValue × CborValue))
  /-- Major type 6: semantic tag wrapping a CBOR item (e.g. Tag 2 positive bignum). -/
  | tag (tagNum : UInt64) (content : CborValue)
  /-- Major type 7 simple 20/21: boolean. -/
  | bool (b : Bool)
  /-- Major type 7 simple 22: null. -/
  | null
  deriving BEq

/-- Errors produced by strict CBOR decoding. -/
inductive CborError where
  | truncated
  | trailingBytes
  | nonCanonicalLength
  | indefiniteLengthUnsupported
  | malformedAdditionalInfo (ai : UInt8)
  | unsupportedMajorType (mt : UInt8)
  | unsupportedSimpleValue (val : UInt64)
  | invalidUtf8
  | lengthOverflow
  | fuelExhausted
  deriving DecidableEq, Repr, BEq

namespace CborValue

private def natToMinimalBEBytesFuel : Nat → Nat → List UInt8 → List UInt8
  | 0, _, acc => acc
  | fuel + 1, k, acc =>
    if k == 0 then acc
    else natToMinimalBEBytesFuel fuel (k / 256) (UInt8.ofNat (k % 256) :: acc)

/-- Encodes a natural number into its minimal RFC 8949 §3.4.3 big-endian byte
string with no leading `0x00` bytes (empty `ByteArray` for `0`). -/
def natToMinimalBEBytes (n : Nat) : ByteArray :=
  let bytes :=
    if n < 2 ^ 128 then
      natToMinimalBEBytesFuel 16 n []
    else
      natToMinimalBEBytesFuel (Nat.log2 n / 8 + 1) n []
  ByteArray.mk bytes.toArray

/-- Converts any natural number to a canonical RFC 8949 `CborValue` matching
`ciborium`'s `serde::Serialize` for `u128`: major-type 0 `.uint` when
`n < 2^64`, or Tag 2 (`0xC2`) positive bignum + minimal big-endian byte string
when `n ≥ 2^64`. -/
def ofNat (n : Nat) : CborValue :=
  if n < 2 ^ 64 then
    .uint (UInt64.ofNat n)
  else
    .tag 2 (.bytes (natToMinimalBEBytes n))

/-- Converts a mathematical integer in `[-2^64, 2^64 - 1]` to a `CborValue`. -/
def ofInt? (n : Int) : Option CborValue :=
  if n ≥ 0 then
    let u := n.toNat
    if u < 2 ^ 64 then some (.uint (UInt64.ofNat u)) else none
  else
    let negArg := (-1 - n).toNat
    if negArg < 2 ^ 64 then some (.nint (UInt64.ofNat negArg)) else none

end CborValue

/-! ## Minimal-length header encoding (RFC 8949 §4.2.1) -/

/-- Encodes a CBOR initial byte and minimal big-endian argument for `majorType`
(`0..7`) and `arg`. -/
def encodeHeader (majorType : UInt8) (arg : UInt64) : ByteArray :=
  let mt : UInt8 := (majorType &&& 0x07) <<< 5
  if arg < 24 then
    ByteArray.mk #[mt ||| arg.toUInt8]
  else if arg ≤ 0xFF then
    ByteArray.mk #[mt ||| 24, arg.toUInt8]
  else if arg ≤ 0xFFFF then
    ByteArray.mk #[
      mt ||| 25,
      ((arg >>> 8) &&& 0xFF).toUInt8,
      (arg &&& 0xFF).toUInt8
    ]
  else if arg ≤ 0xFFFFFFFF then
    ByteArray.mk #[
      mt ||| 26,
      ((arg >>> 24) &&& 0xFF).toUInt8,
      ((arg >>> 16) &&& 0xFF).toUInt8,
      ((arg >>> 8) &&& 0xFF).toUInt8,
      (arg &&& 0xFF).toUInt8
    ]
  else
    ByteArray.mk #[
      mt ||| 27,
      ((arg >>> 56) &&& 0xFF).toUInt8,
      ((arg >>> 48) &&& 0xFF).toUInt8,
      ((arg >>> 40) &&& 0xFF).toUInt8,
      ((arg >>> 32) &&& 0xFF).toUInt8,
      ((arg >>> 24) &&& 0xFF).toUInt8,
      ((arg >>> 16) &&& 0xFF).toUInt8,
      ((arg >>> 8) &&& 0xFF).toUInt8,
      (arg &&& 0xFF).toUInt8
    ]

mutual
  /-- Appends the deterministic CBOR encoding of `v` onto `out`. -/
  def appendEncode (v : CborValue) (out : ByteArray) : ByteArray :=
    match v with
    | .uint n => out ++ encodeHeader 0 n
    | .nint n => out ++ encodeHeader 1 n
    | .bytes bs => out ++ encodeHeader 2 bs.size.toUInt64 ++ bs
    | .text s =>
      let utf8 := s.toUTF8
      out ++ encodeHeader 3 utf8.size.toUInt64 ++ utf8
    | .array items =>
      let out := out ++ encodeHeader 4 items.length.toUInt64
      appendEncodeList items out
    | .map entries =>
      let out := out ++ encodeHeader 5 entries.length.toUInt64
      appendEncodeMap entries out
    | .tag tagNum content =>
      appendEncode content (out ++ encodeHeader 6 tagNum)
    | .bool false => out.push 0xF4
    | .bool true => out.push 0xF5
    | .null => out.push 0xF6

  def appendEncodeList : List CborValue → ByteArray → ByteArray
    | [], out => out
    | item :: rest, out => appendEncodeList rest (appendEncode item out)

  def appendEncodeMap : List (CborValue × CborValue) → ByteArray → ByteArray
    | [], out => out
    | (k, v) :: rest, out =>
      let out := appendEncode k out
      let out := appendEncode v out
      appendEncodeMap rest out
end

/-- Encodes a `CborValue` into deterministic CBOR bytes. -/
def encode (v : CborValue) : ByteArray :=
  appendEncode v ByteArray.empty

/-! ## Strict minimal-length decoder -/

/-- Reads a single byte from `bs` at `pos`, failing with `truncated` at EOF. -/
def readByte (bs : ByteArray) (pos : Nat) : Except CborError (UInt8 × Nat) :=
  if h : pos < bs.size then
    .ok (bs[pos], pos + 1)
  else
    .error .truncated

/-- Reads `len` bytes from `bs` starting at `pos`. -/
def readSlice (bs : ByteArray) (pos len : Nat) : Except CborError (ByteArray × Nat) :=
  if pos + len ≤ bs.size then
    .ok (bs.extract pos (pos + len), pos + len)
  else
    .error .truncated

/-- Decodes a CBOR header at `pos`, enforcing minimal RFC 8949 argument length. -/
def decodeHeader (bs : ByteArray) (pos : Nat) : Except CborError (UInt8 × UInt64 × Nat) := do
  let (initial, pos) ← readByte bs pos
  let mt : UInt8 := initial >>> 5
  let ai : UInt8 := initial &&& 0x1F
  if ai < 24 then
    return (mt, ai.toUInt64, pos)
  else if ai = 24 then
    let (b0, pos) ← readByte bs pos
    if b0 < 24 then
      throw .nonCanonicalLength
    return (mt, b0.toUInt64, pos)
  else if ai = 25 then
    let (b0, pos) ← readByte bs pos
    let (b1, pos) ← readByte bs pos
    let v : UInt64 := (b0.toUInt64 <<< 8) ||| b1.toUInt64
    if v ≤ 0xFF then
      throw .nonCanonicalLength
    return (mt, v, pos)
  else if ai = 26 then
    let (b0, pos) ← readByte bs pos
    let (b1, pos) ← readByte bs pos
    let (b2, pos) ← readByte bs pos
    let (b3, pos) ← readByte bs pos
    let v : UInt64 :=
      (b0.toUInt64 <<< 24) ||| (b1.toUInt64 <<< 16) ||| (b2.toUInt64 <<< 8) ||| b3.toUInt64
    if v ≤ 0xFFFF then
      throw .nonCanonicalLength
    return (mt, v, pos)
  else if ai = 27 then
    let (b0, pos) ← readByte bs pos
    let (b1, pos) ← readByte bs pos
    let (b2, pos) ← readByte bs pos
    let (b3, pos) ← readByte bs pos
    let (b4, pos) ← readByte bs pos
    let (b5, pos) ← readByte bs pos
    let (b6, pos) ← readByte bs pos
    let (b7, pos) ← readByte bs pos
    let v : UInt64 :=
      (b0.toUInt64 <<< 56) ||| (b1.toUInt64 <<< 48)
        ||| (b2.toUInt64 <<< 40) ||| (b3.toUInt64 <<< 32)
        ||| (b4.toUInt64 <<< 24) ||| (b5.toUInt64 <<< 16)
        ||| (b6.toUInt64 <<< 8) ||| b7.toUInt64
    if v ≤ 0xFFFFFFFF then
      throw .nonCanonicalLength
    return (mt, v, pos)
  else if ai = 31 then
    throw .indefiniteLengthUnsupported
  else
    throw (.malformedAdditionalInfo ai)

mutual
  /-- Fuel-bounded total CBOR item decoder. Because every CBOR item consumes at
  least one byte, `fuel = bs.size + 1` suffices for every valid encoding. -/
  def decodeAt : Nat → ByteArray → Nat → Except CborError (CborValue × Nat)
    | 0, _, _ => .error .fuelExhausted
    | fuel + 1, bs, pos => do
      let (mt, arg, pos) ← decodeHeader bs pos
      match mt.toNat with
      | 0 => return (.uint arg, pos)
      | 1 => return (.nint arg, pos)
      | 2 =>
        let len := arg.toNat
        if len > bs.size - pos then
          throw .truncated
        let (slice, pos) ← readSlice bs pos len
        return (.bytes slice, pos)
      | 3 =>
        let len := arg.toNat
        if len > bs.size - pos then
          throw .truncated
        let (slice, pos) ← readSlice bs pos len
        match String.fromUTF8? slice with
        | some s => return (.text s, pos)
        | none => throw .invalidUtf8
      | 4 =>
        let count := arg.toNat
        if count > bs.size - pos then
          throw .truncated
        let (items, pos) ← decodeArray fuel bs pos count #[]
        return (.array items.toList, pos)
      | 5 =>
        let count := arg.toNat
        if count > (bs.size - pos) / 2 then
          throw .truncated
        let (entries, pos) ← decodeMap fuel bs pos count #[]
        return (.map entries.toList, pos)
      | 6 =>
        let (content, pos) ← decodeAt fuel bs pos
        return (.tag arg content, pos)
      | 7 =>
        if arg = 20 then return (.bool false, pos)
        else if arg = 21 then return (.bool true, pos)
        else if arg = 22 then return (.null, pos)
        else throw (.unsupportedSimpleValue arg)
      | _ => throw (.unsupportedMajorType mt)

  def decodeArray :
      Nat → ByteArray → Nat → Nat → Array CborValue →
        Except CborError (Array CborValue × Nat)
    | _, _, pos, 0, acc => .ok (acc, pos)
    | 0, _, _, _ + 1, _ => .error .fuelExhausted
    | fuel + 1, bs, pos, count + 1, acc => do
      let (item, pos) ← decodeAt fuel bs pos
      decodeArray fuel bs pos count (acc.push item)

  def decodeMap :
      Nat → ByteArray → Nat → Nat → Array (CborValue × CborValue) →
        Except CborError (Array (CborValue × CborValue) × Nat)
    | _, _, pos, 0, acc => .ok (acc, pos)
    | 0, _, _, _ + 1, _ => .error .fuelExhausted
    | fuel + 1, bs, pos, count + 1, acc => do
      let (k, pos) ← decodeAt fuel bs pos
      let (v, pos) ← decodeAt fuel bs pos
      decodeMap fuel bs pos count (acc.push (k, v))
end

/-- Decodes one complete canonical CBOR value, rejecting trailing bytes. -/
def decode (bs : ByteArray) : Except CborError CborValue := do
  -- `2 * bs.size + 2` guarantees enough fuel even for maximally nested maps/arrays.
  let (val, pos) ← decodeAt (2 * bs.size + 2) bs 0
  if pos = bs.size then
    return val
  else
    throw .trailingBytes

/-! ## Header and round-trip theorems -/

/-- Unsigned integers encode directly as major-type 0 minimal headers. -/
theorem encode_uint_header (n : UInt64) : encode (.uint n) = encodeHeader 0 n := by
  simp [encode, appendEncode]

/-- Negative integers encode directly as major-type 1 minimal headers. -/
theorem encode_nint_header (n : UInt64) : encode (.nint n) = encodeHeader 1 n := by
  simp [encode, appendEncode]

/-- Small arguments `< 24` encode as a single header byte. -/
theorem encodeHeader_size_small (mt : UInt8) (arg : UInt64) (h : arg < 24) :
    (encodeHeader mt arg).size = 1 := by
  simp [encodeHeader, h]; rfl

/-- Arguments in `24 .. 255` encode as 2 header bytes. -/
theorem encodeHeader_size_u8 (mt : UInt8) (arg : UInt64) (h1 : ¬(arg < 24)) (h2 : arg ≤ 0xFF) :
    (encodeHeader mt arg).size = 2 := by
  simp [encodeHeader, h1, h2]; rfl

/-- Arguments in `256 .. 65535` encode as 3 header bytes. -/
theorem encodeHeader_size_u16 (mt : UInt8) (arg : UInt64)
    (h1 : ¬(arg < 24)) (h2 : ¬(arg ≤ 0xFF)) (h3 : arg ≤ 0xFFFF) :
    (encodeHeader mt arg).size = 3 := by
  simp [encodeHeader, h1, h2, h3]; rfl

/-- Arguments in `65536 .. 2^32 - 1` encode as 5 header bytes. -/
theorem encodeHeader_size_u32 (mt : UInt8) (arg : UInt64)
    (h1 : ¬(arg < 24)) (h2 : ¬(arg ≤ 0xFF)) (h3 : ¬(arg ≤ 0xFFFF)) (h4 : arg ≤ 0xFFFFFFFF) :
    (encodeHeader mt arg).size = 5 := by
  simp [encodeHeader, h1, h2, h3, h4]; rfl

/-- Arguments `≥ 2^32` encode as 9 header bytes. -/
theorem encodeHeader_size_u64 (mt : UInt8) (arg : UInt64)
    (h1 : ¬(arg < 24)) (h2 : ¬(arg ≤ 0xFF)) (h3 : ¬(arg ≤ 0xFFFF)) (h4 : ¬(arg ≤ 0xFFFFFFFF)) :
    (encodeHeader mt arg).size = 9 := by
  simp [encodeHeader, h1, h2, h3, h4]; rfl

/-- `false` encodes to exact byte `0xF4`. -/
theorem encode_bool_false : encode (.bool false) = ByteArray.mk #[0xF4] := rfl

/-- `true` encodes to exact byte `0xF5`. -/
theorem encode_bool_true : encode (.bool true) = ByteArray.mk #[0xF5] := rfl

/-- `null` encodes to exact byte `0xF6`. -/
theorem encode_null : encode .null = ByteArray.mk #[0xF6] := rfl

/-- Natural numbers `< 2^64` encode via `CborValue.ofNat` as normal major-type 0 headers. -/
theorem encode_ofNat_small (n : Nat) (h : n < 2 ^ 64) :
    encode (CborValue.ofNat n) = encodeHeader 0 (UInt64.ofNat n) := by
  simp [CborValue.ofNat, h, encode, appendEncode]

/-- `2^64` encodes via `CborValue.ofNat` as RFC 8949 Tag 2 (`0xC2`) + 9-byte
minimal big-endian bignum (`0x49 01 00 00 00 00 00 00 00 00`), never truncating
to `0`. -/
theorem encode_ofNat_bignum_2_64 :
    encode (CborValue.ofNat (2 ^ 64)) =
      ByteArray.mk #[0xC2, 0x49, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00] := rfl

/-- `CborValue.ofNat (2^64 + 7)` does NOT truncate modulo `2^64` to `7`. -/
theorem encode_ofNat_bignum_no_truncation :
    encode (CborValue.ofNat (2 ^ 64 + 7)) ≠ encode (CborValue.ofNat 7) := by
  decide

private def bignum2_64_wire : ByteArray :=
  ByteArray.mk #[0xC2, 0x49, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]

private def bignum2_64_payload : ByteArray :=
  ByteArray.mk #[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]

/-- RFC 8949 Tag 2 positive bignum for `2^64` round-trips through `decode`. -/
theorem decode_encode_bignum_2_64 :
    decode (encode (CborValue.ofNat (2 ^ 64))) = .ok (CborValue.ofNat (2 ^ 64)) := by
  have henc : encode (CborValue.ofNat (2 ^ 64)) = bignum2_64_wire := encode_ofNat_bignum_2_64
  have hof : CborValue.ofNat (2 ^ 64) = .tag 2 (.bytes bignum2_64_payload) := rfl
  rw [henc, hof]
  have hsz : bignum2_64_wire.size = 11 := rfl
  have h0 : 0 < bignum2_64_wire.size := by decide
  have h1 : 1 < bignum2_64_wire.size := by decide
  have hget0 : bignum2_64_wire[0]'h0 = 0xC2 := rfl
  have hget1 : bignum2_64_wire[1]'h1 = 0x49 := rfl
  have hhdr0 : decodeHeader bignum2_64_wire 0 = .ok (6, 2, 1) := by
    unfold decodeHeader readByte
    simp only [h0, ↓reduceDIte, hget0, show ((0xC2 : UInt8) &&& 0x1F) < 24 by decide,
      ↓reduceIte, bind, Except.bind, pure, Except.pure]
    rfl
  have hhdr1 : decodeHeader bignum2_64_wire 1 = .ok (2, 9, 2) := by
    unfold decodeHeader readByte
    simp only [h1, ↓reduceDIte, hget1, show ((0x49 : UInt8) &&& 0x1F) < 24 by decide,
      ↓reduceIte, bind, Except.bind, pure, Except.pure]
    rfl
  unfold decode
  rw [hsz]
  change (do
    let (val, pos) ← decodeAt 24 bignum2_64_wire 0
    if pos = 11 then return val else throw CborError.trailingBytes) = _
  unfold decodeAt
  simp only [hhdr0, bind, Except.bind, pure, Except.pure]
  unfold decodeAt
  simp only [hhdr1, bind, Except.bind, pure, Except.pure, hsz,
    show ¬ ((9 : UInt64).toNat > 11 - 2) by decide, ↓reduceIte]
  rfl

private theorem decode_single_simple (b : UInt8) (v : CborValue)
    (h1 : b &&& 0x1F < 24)
    (hmt : (b >>> 5).toNat = 7)
    (hv : (if (b &&& 0x1F).toUInt64 = 20 then Except.ok (CborValue.bool false)
           else if (b &&& 0x1F).toUInt64 = 21 then Except.ok (CborValue.bool true)
           else if (b &&& 0x1F).toUInt64 = 22 then Except.ok CborValue.null
           else Except.error (CborError.unsupportedSimpleValue (b &&& 0x1F).toUInt64)) = .ok v) :
    decode (ByteArray.mk #[b]) = .ok v := by
  have hsz : (ByteArray.mk #[b]).size = 1 := rfl
  have h0 : 0 < (ByteArray.mk #[b]).size := by omega
  have hget : (ByteArray.mk #[b])[0]'h0 = b := rfl
  unfold decode
  rw [hsz]
  unfold decodeAt decodeHeader readByte
  simp only [h0, ↓reduceDIte, hget, h1, ↓reduceIte, bind, Except.bind, pure, Except.pure, hmt]
  split at hv
  · rename_i hc
    simp only [hc, ↓reduceIte]
    cases hv; rfl
  · rename_i hc
    simp only [hc, ↓reduceIte]
    split at hv
    · rename_i hc2
      simp only [hc2, ↓reduceIte]
      cases hv; rfl
    · rename_i hc2
      simp only [hc2, ↓reduceIte]
      split at hv
      · rename_i hc3
        simp only [hc3, ↓reduceIte]
        cases hv; rfl
      · cases hv

/-- Encoding and decoding `bool` round-trips identically. -/
theorem decode_encode_bool (b : Bool) : decode (encode (.bool b)) = .ok (.bool b) := by
  cases b
  · rw [encode_bool_false]
    exact decode_single_simple 0xF4 (.bool false) (by decide) (by decide) rfl
  · rw [encode_bool_true]
    exact decode_single_simple 0xF5 (.bool true) (by decide) (by decide) rfl

/-- Encoding and decoding `null` round-trips identically. -/
theorem decode_encode_null : decode (encode .null) = .ok .null := by
  rw [encode_null]
  exact decode_single_simple 0xF6 .null (by decide) (by decide) rfl

/-- Deterministic CBOR encoding is a pure function of its input value. -/
theorem encode_deterministic (a b : CborValue) (h : a = b) : encode a = encode b := by
  subst h; rfl

end Crucible.Codec.Cbor
