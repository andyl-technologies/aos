/-!
# Pure Lean 4 BLAKE3 cryptographic hash

Complete, zero-dependency Lean 4 implementation of BLAKE3 (32-byte output)
supporting unkeyed hashing (`hash`), 32-byte keyed hashing (`keyedHash`), and
domain-separated key derivation (`deriveKey`), including the full 1024-byte
chunk Merkle tree and CV stack reduction.

## Performance design

`compress` operates on 16 unboxed scalar `UInt32` state words and 16 scalar
message words with all 7 rounds unrolled in straight-line code so Lean 4's C
backend keeps the compression state in machine registers without per-round
heap allocations.

## Theorems

* `words8ToBytes_size`: every 8-word chaining value serializes to 32 bytes.
* `hash_size`, `keyedHash_size`, `deriveKey_size`: every BLAKE3 digest is
  structurally guaranteed to have length 32 (without unfolding `compress` in
  the kernel).
* `hash_deterministic`, `keyedHash_deterministic`, `deriveKey_deterministic`:
  pure functional determinism.
* `toHex_length`: every 32-byte `Blake3Digest` renders to a 64-character
  lowercase hexadecimal string.
-/

namespace Crucible.Crypto.Blake3

/-! ## Specification constants -/

/-- BLAKE3 block size in bytes (64). -/
def BLOCK_LEN : Nat := 64

/-- BLAKE3 chunk size in bytes (1024 = 16 blocks). -/
def CHUNK_LEN : Nat := 1024

/-- Standard BLAKE3 digest size in bytes (32). -/
def OUT_LEN : Nat := 32

/-- Domain flag: first block of a chunk (`1 <<< 0`). -/
def FLAG_CHUNK_START : UInt32 := 1

/-- Domain flag: final block of a chunk (`1 <<< 1`). -/
def FLAG_CHUNK_END : UInt32 := 2

/-- Domain flag: internal Merkle parent node (`1 <<< 2`). -/
def FLAG_PARENT : UInt32 := 4

/-- Domain flag: root output compression (`1 <<< 3`). -/
def FLAG_ROOT : UInt32 := 8

/-- Domain flag: keyed hash mode (`1 <<< 4`). -/
def FLAG_KEYED_HASH : UInt32 := 16

/-- Domain flag: key-derivation context hash (`1 <<< 5`). -/
def FLAG_DERIVE_KEY_CONTEXT : UInt32 := 32

/-- Domain flag: key-derivation material hash (`1 <<< 6`). -/
def FLAG_DERIVE_KEY_MATERIAL : UInt32 := 64

/-- Initial vector word 0 (`sqrt(2)`). -/
def IV0 : UInt32 := 0x6A09E667
/-- Initial vector word 1 (`sqrt(3)`). -/
def IV1 : UInt32 := 0xBB67AE85
/-- Initial vector word 2 (`sqrt(5)`). -/
def IV2 : UInt32 := 0x3C6EF372
/-- Initial vector word 3 (`sqrt(7)`). -/
def IV3 : UInt32 := 0xA54FF53A
/-- Initial vector word 4 (`sqrt(11)`). -/
def IV4 : UInt32 := 0x510E527F
/-- Initial vector word 5 (`sqrt(13)`). -/
def IV5 : UInt32 := 0x9B05688C
/-- Initial vector word 6 (`sqrt(17)`). -/
def IV6 : UInt32 := 0x1F83D9AB
/-- Initial vector word 7 (`sqrt(19)`). -/
def IV7 : UInt32 := 0x5BE0CD19

/-! ## Unboxed 8-word chaining value and typed digest -/

/-- Eight unboxed little-endian 32-bit words representing a BLAKE3 chaining
value or 256-bit key. -/
structure Words8 where
  w0 : UInt32
  w1 : UInt32
  w2 : UInt32
  w3 : UInt32
  w4 : UInt32
  w5 : UInt32
  w6 : UInt32
  w7 : UInt32
  deriving DecidableEq, Repr, BEq

/-- The standard BLAKE3 initial vector as an 8-word chaining value. -/
def IV : Words8 :=
  { w0 := IV0, w1 := IV1, w2 := IV2, w3 := IV3,
    w4 := IV4, w5 := IV5, w6 := IV6, w7 := IV7 }

/-- Type-tagged 32-byte BLAKE3-256 digest. -/
structure Blake3Digest where
  /-- Exact 32 raw digest bytes. -/
  bytes : ByteArray
  deriving BEq, DecidableEq

/-- Lowercase hexadecimal ASCII digit for a 4-bit nibble (`0..15`). -/
@[inline]
def hexDigitChar (n : UInt8) : Char :=
  let v := n &&& 0x0F
  if v < 10 then
    Char.ofNat (48 + v.toNat)
  else
    Char.ofNat (87 + v.toNat)

/-- Parses one hexadecimal ASCII character (`0-9`, `a-f`, `A-F`) into a nibble. -/
@[inline]
def parseHexNibble (c : Char) : Option UInt8 :=
  let n := c.toNat
  if 48 ≤ n && n ≤ 57 then
    some (UInt8.ofNat (n - 48))
  else if 97 ≤ n && n ≤ 102 then
    some (UInt8.ofNat (n - 87))
  else if 65 ≤ n && n ≤ 70 then
    some (UInt8.ofNat (n - 55))
  else
    none

/-- Encodes a `ByteArray` into a lowercase hexadecimal string (two characters
per byte). -/
def bytesToHex (bs : ByteArray) : String :=
  let chars : List Char :=
    bs.data.toList.flatMap fun (b : UInt8) =>
      [hexDigitChar (b >>> 4), hexDigitChar (b &&& 0x0F)]
  String.ofList chars

/-- Decodes an even-length hexadecimal string into a `ByteArray`. -/
def bytesOfHex? (s : String) : Option ByteArray :=
  let rec go : List Char → ByteArray → Option ByteArray
    | [], acc => some acc
    | [_], _ => none
    | hi :: lo :: rest, acc => do
      let h ← parseHexNibble hi
      let l ← parseHexNibble lo
      go rest (acc.push ((h <<< 4) ||| l))
  go s.toList ByteArray.empty

namespace Blake3Digest

/-- Renders the digest as a 64-character lowercase hexadecimal string. -/
def toHex (d : Blake3Digest) : String :=
  bytesToHex d.bytes

/-- Parses a 64-character hexadecimal string into a 32-byte `Blake3Digest`. -/
def ofHex? (s : String) : Option Blake3Digest :=
  match bytesOfHex? s with
  | some bs => if bs.size = OUT_LEN then some ⟨bs⟩ else none
  | none => none

end Blake3Digest

instance : Repr Blake3Digest where
  reprPrec d _ := s!"Blake3Digest({d.toHex})"

/-! ## Little-endian word conversion -/

/-- Reads a single byte from `bs` at `idx`, returning `0` when out of range. -/
@[inline]
def byteAt (bs : ByteArray) (idx : Nat) : UInt8 :=
  if h : idx < bs.size then bs[idx] else 0

/-- Reads a little-endian `UInt32` from `bs` at byte offset `off`, zero-padding
any bytes past `bs.size` or `limit`. -/
@[inline]
def loadU32LEBounded (bs : ByteArray) (off limit : Nat) : UInt32 :=
  let b0 : UInt32 := if off < limit then (byteAt bs off).toUInt32 else 0
  let b1 : UInt32 := if off + 1 < limit then (byteAt bs (off + 1)).toUInt32 else 0
  let b2 : UInt32 := if off + 2 < limit then (byteAt bs (off + 2)).toUInt32 else 0
  let b3 : UInt32 := if off + 3 < limit then (byteAt bs (off + 3)).toUInt32 else 0
  b0 ||| (b1 <<< 8) ||| (b2 <<< 16) ||| (b3 <<< 24)

/-- Reads a little-endian `UInt32` from an in-bounds 4-byte slice of `bs`. -/
@[inline]
def loadU32LEFast (bs : ByteArray) (off : Nat) (h : off + 4 ≤ bs.size) : UInt32 :=
  let b0 := bs[off]'(by omega) |>.toUInt32
  let b1 := bs[off + 1]'(by omega) |>.toUInt32
  let b2 := bs[off + 2]'(by omega) |>.toUInt32
  let b3 := bs[off + 3]'(by omega) |>.toUInt32
  b0 ||| (b1 <<< 8) ||| (b2 <<< 16) ||| (b3 <<< 24)

/-- Parses the first 32 bytes of `key` as 8 little-endian `UInt32` words
(zero-padding if shorter than 32 bytes). -/
def words8FromBytes (key : ByteArray) : Words8 :=
  let lim := min key.size 32
  { w0 := loadU32LEBounded key 0 lim
    w1 := loadU32LEBounded key 4 lim
    w2 := loadU32LEBounded key 8 lim
    w3 := loadU32LEBounded key 12 lim
    w4 := loadU32LEBounded key 16 lim
    w5 := loadU32LEBounded key 20 lim
    w6 := loadU32LEBounded key 24 lim
    w7 := loadU32LEBounded key 28 lim }

/-- Serializes 8 little-endian `UInt32` words into an exact 32-byte array. -/
def words8ToBytes (w : Words8) : ByteArray :=
  ByteArray.mk #[
    (w.w0 &&& 0xFF).toUInt8,
    ((w.w0 >>> 8) &&& 0xFF).toUInt8,
    ((w.w0 >>> 16) &&& 0xFF).toUInt8,
    ((w.w0 >>> 24) &&& 0xFF).toUInt8,
    (w.w1 &&& 0xFF).toUInt8,
    ((w.w1 >>> 8) &&& 0xFF).toUInt8,
    ((w.w1 >>> 16) &&& 0xFF).toUInt8,
    ((w.w1 >>> 24) &&& 0xFF).toUInt8,
    (w.w2 &&& 0xFF).toUInt8,
    ((w.w2 >>> 8) &&& 0xFF).toUInt8,
    ((w.w2 >>> 16) &&& 0xFF).toUInt8,
    ((w.w2 >>> 24) &&& 0xFF).toUInt8,
    (w.w3 &&& 0xFF).toUInt8,
    ((w.w3 >>> 8) &&& 0xFF).toUInt8,
    ((w.w3 >>> 16) &&& 0xFF).toUInt8,
    ((w.w3 >>> 24) &&& 0xFF).toUInt8,
    (w.w4 &&& 0xFF).toUInt8,
    ((w.w4 >>> 8) &&& 0xFF).toUInt8,
    ((w.w4 >>> 16) &&& 0xFF).toUInt8,
    ((w.w4 >>> 24) &&& 0xFF).toUInt8,
    (w.w5 &&& 0xFF).toUInt8,
    ((w.w5 >>> 8) &&& 0xFF).toUInt8,
    ((w.w5 >>> 16) &&& 0xFF).toUInt8,
    ((w.w5 >>> 24) &&& 0xFF).toUInt8,
    (w.w6 &&& 0xFF).toUInt8,
    ((w.w6 >>> 8) &&& 0xFF).toUInt8,
    ((w.w6 >>> 16) &&& 0xFF).toUInt8,
    ((w.w6 >>> 24) &&& 0xFF).toUInt8,
    (w.w7 &&& 0xFF).toUInt8,
    ((w.w7 >>> 8) &&& 0xFF).toUInt8,
    ((w.w7 >>> 16) &&& 0xFF).toUInt8,
    ((w.w7 >>> 24) &&& 0xFF).toUInt8
  ]

/-! ## Unboxed 7-round compression function -/

/-- Right-rotates a 32-bit word by `n` bits (`0 < n < 32`). -/
@[inline]
def rotr32 (x n : UInt32) : UInt32 :=
  (x >>> n) ||| (x <<< (32 - n))

/-- Single BLAKE3 quarter-round `G(a, b, c, d, mx, my)`. Marked `@[inline]` so
the compiler scalarizes the returned 4-tuple directly into C `uint32_t` locals. -/
@[inline]
def gStep (a b c d mx my : UInt32) : UInt32 × UInt32 × UInt32 × UInt32 :=
  let a := a + b + mx
  let d := rotr32 (d ^^^ a) 16
  let c := c + d
  let b := rotr32 (b ^^^ c) 12
  let a := a + b + my
  let d := rotr32 (d ^^^ a) 8
  let c := c + d
  let b := rotr32 (b ^^^ c) 7
  (a, b, c, d)

/-- BLAKE3 7-round compression returning the truncated 8-word chaining value
(`v[0..7] ^^^ v[8..15]`). -/
def compressWords
    (cv : Words8)
    (m0 m1 m2 m3 m4 m5 m6 m7 m8 m9 m10 m11 m12 m13 m14 m15 : UInt32)
    (counter : UInt64)
    (blockLen flags : UInt32) : Words8 :=
  let v0 := cv.w0
  let v1 := cv.w1
  let v2 := cv.w2
  let v3 := cv.w3
  let v4 := cv.w4
  let v5 := cv.w5
  let v6 := cv.w6
  let v7 := cv.w7
  let v8 := IV0
  let v9 := IV1
  let v10 := IV2
  let v11 := IV3
  let v12 := counter.toUInt32
  let v13 := (counter >>> 32).toUInt32
  let v14 := blockLen
  let v15 := flags

  -- Round 1
  let (v0, v4, v8, v12) := gStep v0 v4 v8 v12 m0 m1
  let (v1, v5, v9, v13) := gStep v1 v5 v9 v13 m2 m3
  let (v2, v6, v10, v14) := gStep v2 v6 v10 v14 m4 m5
  let (v3, v7, v11, v15) := gStep v3 v7 v11 v15 m6 m7
  let (v0, v5, v10, v15) := gStep v0 v5 v10 v15 m8 m9
  let (v1, v6, v11, v12) := gStep v1 v6 v11 v12 m10 m11
  let (v2, v7, v8, v13) := gStep v2 v7 v8 v13 m12 m13
  let (v3, v4, v9, v14) := gStep v3 v4 v9 v14 m14 m15

  -- Permute message schedule: [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
  -- Round 2
  let (v0, v4, v8, v12) := gStep v0 v4 v8 v12 m2 m6
  let (v1, v5, v9, v13) := gStep v1 v5 v9 v13 m3 m10
  let (v2, v6, v10, v14) := gStep v2 v6 v10 v14 m7 m0
  let (v3, v7, v11, v15) := gStep v3 v7 v11 v15 m4 m13
  let (v0, v5, v10, v15) := gStep v0 v5 v10 v15 m1 m11
  let (v1, v6, v11, v12) := gStep v1 v6 v11 v12 m12 m5
  let (v2, v7, v8, v13) := gStep v2 v7 v8 v13 m9 m14
  let (v3, v4, v9, v14) := gStep v3 v4 v9 v14 m15 m8

  -- Permute^2: [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1]
  -- Round 3
  let (v0, v4, v8, v12) := gStep v0 v4 v8 v12 m3 m4
  let (v1, v5, v9, v13) := gStep v1 v5 v9 v13 m10 m12
  let (v2, v6, v10, v14) := gStep v2 v6 v10 v14 m13 m2
  let (v3, v7, v11, v15) := gStep v3 v7 v11 v15 m7 m14
  let (v0, v5, v10, v15) := gStep v0 v5 v10 v15 m6 m5
  let (v1, v6, v11, v12) := gStep v1 v6 v11 v12 m9 m0
  let (v2, v7, v8, v13) := gStep v2 v7 v8 v13 m11 m15
  let (v3, v4, v9, v14) := gStep v3 v4 v9 v14 m8 m1

  -- Permute^3: [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6]
  -- Round 4
  let (v0, v4, v8, v12) := gStep v0 v4 v8 v12 m10 m7
  let (v1, v5, v9, v13) := gStep v1 v5 v9 v13 m12 m9
  let (v2, v6, v10, v14) := gStep v2 v6 v10 v14 m14 m3
  let (v3, v7, v11, v15) := gStep v3 v7 v11 v15 m13 m15
  let (v0, v5, v10, v15) := gStep v0 v5 v10 v15 m4 m0
  let (v1, v6, v11, v12) := gStep v1 v6 v11 v12 m11 m2
  let (v2, v7, v8, v13) := gStep v2 v7 v8 v13 m5 m8
  let (v3, v4, v9, v14) := gStep v3 v4 v9 v14 m1 m6

  -- Permute^4: [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4]
  -- Round 5
  let (v0, v4, v8, v12) := gStep v0 v4 v8 v12 m12 m13
  let (v1, v5, v9, v13) := gStep v1 v5 v9 v13 m9 m11
  let (v2, v6, v10, v14) := gStep v2 v6 v10 v14 m15 m10
  let (v3, v7, v11, v15) := gStep v3 v7 v11 v15 m14 m8
  let (v0, v5, v10, v15) := gStep v0 v5 v10 v15 m7 m2
  let (v1, v6, v11, v12) := gStep v1 v6 v11 v12 m5 m3
  let (v2, v7, v8, v13) := gStep v2 v7 v8 v13 m0 m1
  let (v3, v4, v9, v14) := gStep v3 v4 v9 v14 m6 m4

  -- Permute^5: [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7]
  -- Round 6
  let (v0, v4, v8, v12) := gStep v0 v4 v8 v12 m9 m14
  let (v1, v5, v9, v13) := gStep v1 v5 v9 v13 m11 m5
  let (v2, v6, v10, v14) := gStep v2 v6 v10 v14 m8 m12
  let (v3, v7, v11, v15) := gStep v3 v7 v11 v15 m15 m1
  let (v0, v5, v10, v15) := gStep v0 v5 v10 v15 m13 m3
  let (v1, v6, v11, v12) := gStep v1 v6 v11 v12 m0 m10
  let (v2, v7, v8, v13) := gStep v2 v7 v8 v13 m2 m6
  let (v3, v4, v9, v14) := gStep v3 v4 v9 v14 m4 m7

  -- Permute^6: [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13]
  -- Round 7
  let (v0, v4, v8, v12) := gStep v0 v4 v8 v12 m11 m15
  let (v1, v5, v9, v13) := gStep v1 v5 v9 v13 m5 m0
  let (v2, v6, v10, v14) := gStep v2 v6 v10 v14 m1 m9
  let (v3, v7, v11, v15) := gStep v3 v7 v11 v15 m8 m6
  let (v0, v5, v10, v15) := gStep v0 v5 v10 v15 m14 m10
  let (v1, v6, v11, v12) := gStep v1 v6 v11 v12 m2 m12
  let (v2, v7, v8, v13) := gStep v2 v7 v8 v13 m3 m4
  let (v3, v4, v9, v14) := gStep v3 v4 v9 v14 m7 m13

  { w0 := v0 ^^^ v8
    w1 := v1 ^^^ v9
    w2 := v2 ^^^ v10
    w3 := v3 ^^^ v11
    w4 := v4 ^^^ v12
    w5 := v5 ^^^ v13
    w6 := v6 ^^^ v14
    w7 := v7 ^^^ v15 }

/-- Compresses one block slice `bs[off ..< off + blockLen]` directly without
copying into an intermediate buffer. -/
def compressBlock
    (cv : Words8)
    (bs : ByteArray)
    (off blockLen : Nat)
    (counter : UInt64)
    (flags : UInt32) : Words8 :=
  if h : blockLen = BLOCK_LEN ∧ off + BLOCK_LEN ≤ bs.size then
    let hbound : off + 64 ≤ bs.size := h.2
    compressWords cv
      (loadU32LEFast bs off (by omega))
      (loadU32LEFast bs (off + 4) (by omega))
      (loadU32LEFast bs (off + 8) (by omega))
      (loadU32LEFast bs (off + 12) (by omega))
      (loadU32LEFast bs (off + 16) (by omega))
      (loadU32LEFast bs (off + 20) (by omega))
      (loadU32LEFast bs (off + 24) (by omega))
      (loadU32LEFast bs (off + 28) (by omega))
      (loadU32LEFast bs (off + 32) (by omega))
      (loadU32LEFast bs (off + 36) (by omega))
      (loadU32LEFast bs (off + 40) (by omega))
      (loadU32LEFast bs (off + 44) (by omega))
      (loadU32LEFast bs (off + 48) (by omega))
      (loadU32LEFast bs (off + 52) (by omega))
      (loadU32LEFast bs (off + 56) (by omega))
      (loadU32LEFast bs (off + 60) (by omega))
      counter 64 flags
  else
    let lim := min (off + blockLen) bs.size
    compressWords cv
      (loadU32LEBounded bs off lim)
      (loadU32LEBounded bs (off + 4) lim)
      (loadU32LEBounded bs (off + 8) lim)
      (loadU32LEBounded bs (off + 12) lim)
      (loadU32LEBounded bs (off + 16) lim)
      (loadU32LEBounded bs (off + 20) lim)
      (loadU32LEBounded bs (off + 24) lim)
      (loadU32LEBounded bs (off + 28) lim)
      (loadU32LEBounded bs (off + 32) lim)
      (loadU32LEBounded bs (off + 36) lim)
      (loadU32LEBounded bs (off + 40) lim)
      (loadU32LEBounded bs (off + 44) lim)
      (loadU32LEBounded bs (off + 48) lim)
      (loadU32LEBounded bs (off + 52) lim)
      (loadU32LEBounded bs (off + 56) lim)
      (loadU32LEBounded bs (off + 60) lim)
      counter blockLen.toUInt32 flags

/-- Compresses a Merkle parent node from its left and right 8-word children. -/
@[inline]
def parentCV (keyWords left right : Words8) (flags : UInt32) : Words8 :=
  compressWords keyWords
    left.w0 left.w1 left.w2 left.w3 left.w4 left.w5 left.w6 left.w7
    right.w0 right.w1 right.w2 right.w3 right.w4 right.w5 right.w6 right.w7
    0 64 (flags ||| FLAG_PARENT)

/-! ## Chunk compression and Merkle tree CV stack -/

/-- Compresses one chunk `bs[chunkStart ..< chunkStart + chunkLen]` of length
`0 ≤ chunkLen ≤ 1024`. When `isRoot` is true, `FLAG_ROOT` is set on the final
block of the chunk. -/
def compressChunk
    (keyWords : Words8)
    (bs : ByteArray)
    (chunkStart chunkLen : Nat)
    (chunkCounter : UInt64)
    (baseFlags : UInt32)
    (isRoot : Bool) : Words8 :=
  if chunkLen = 0 then
    let flags := baseFlags ||| FLAG_CHUNK_START ||| FLAG_CHUNK_END |||
      (if isRoot then FLAG_ROOT else 0)
    compressWords keyWords 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 chunkCounter 0 flags
  else
    let numBlocks := (chunkLen + BLOCK_LEN - 1) / BLOCK_LEN
    let rec loop (b : Nat) (rem : Nat) (cv : Words8) : Words8 :=
      match rem with
      | 0 => cv
      | r + 1 =>
        let off := chunkStart + b * BLOCK_LEN
        let blockLen := min BLOCK_LEN (chunkLen - b * BLOCK_LEN)
        let startFlag := if b = 0 then FLAG_CHUNK_START else 0
        let endFlag :=
          if r = 0 then
            FLAG_CHUNK_END ||| (if isRoot then FLAG_ROOT else 0)
          else
            0
        let nextCV := compressBlock cv bs off blockLen chunkCounter
          (baseFlags ||| startFlag ||| endFlag)
        loop (b + 1) r nextCV
    loop 0 numBlocks keyWords

/-- Merges completed power-of-two subtrees on the CV stack after finishing
`totalChunks` chunks (`totalChunks ≥ 1`), then pushes the merged CV. -/
def pushChunkCV
    (keyWords : Words8)
    (baseFlags : UInt32)
    (stack : List Words8)
    (cv : Words8)
    (totalChunks : Nat) : List Words8 :=
  let rec merge (fuel : Nat) (st : List Words8) (cur : Words8) (n : Nat) : List Words8 :=
    match fuel with
    | 0 => cur :: st
    | f + 1 =>
      if n % 2 = 0 then
        match st with
        | [] => cur :: st
        | left :: rest =>
          merge f rest (parentCV keyWords left cur baseFlags) (n / 2)
      else
        cur :: st
  merge (stack.length + 1) stack cv totalChunks

/-- Reduces the remaining CV stack with the final chunk's CV, marking the top
parent compression with `FLAG_ROOT`. -/
def finalizeStack
    (keyWords : Words8)
    (baseFlags : UInt32)
    (stack : List Words8)
    (cur : Words8) : Words8 :=
  match stack with
  | [] => cur
  | [left] => parentCV keyWords left cur (baseFlags ||| FLAG_ROOT)
  | left :: rest =>
    finalizeStack keyWords baseFlags rest (parentCV keyWords left cur baseFlags)

/-- Core BLAKE3 tree hash producing an 8-word root chaining value for any key
words, base domain flags, and arbitrary-length input. -/
def hashWords (keyWords : Words8) (baseFlags : UInt32) (input : ByteArray) : Words8 :=
  if input.size ≤ CHUNK_LEN then
    compressChunk keyWords input 0 input.size 0 baseFlags true
  else
    let numChunks := (input.size + CHUNK_LEN - 1) / CHUNK_LEN
    let rec loop (c : Nat) (rem : Nat) (stack : List Words8) : Words8 :=
      match rem with
      | 0 => keyWords
      | 1 =>
        let start := c * CHUNK_LEN
        let len := input.size - start
        let lastCV := compressChunk keyWords input start len c.toUInt64 baseFlags false
        finalizeStack keyWords baseFlags stack lastCV
      | r + 2 =>
        let start := c * CHUNK_LEN
        let chunkCV := compressChunk keyWords input start CHUNK_LEN c.toUInt64 baseFlags false
        let nextStack := pushChunkCV keyWords baseFlags stack chunkCV (c + 1)
        loop (c + 1) (r + 1) nextStack
    loop 0 numChunks []

/-! ## Public BLAKE3 API -/

/-- Computes the standard unkeyed 32-byte BLAKE3 hash of `input`. -/
def hash (input : ByteArray) : Blake3Digest :=
  ⟨words8ToBytes (hashWords IV 0 input)⟩

/-- Computes the 32-byte keyed BLAKE3 MAC of `input` under a 32-byte `key`. -/
def keyedHash (key : ByteArray) (input : ByteArray) : Blake3Digest :=
  ⟨words8ToBytes (hashWords (words8FromBytes key) FLAG_KEYED_HASH input)⟩

/-- Computes the 32-byte BLAKE3 key derivation for `context` and `material`. -/
def deriveKey (context : String) (material : ByteArray) : Blake3Digest :=
  let contextKey := hashWords IV FLAG_DERIVE_KEY_CONTEXT context.toUTF8
  ⟨words8ToBytes (hashWords contextKey FLAG_DERIVE_KEY_MATERIAL material)⟩

/-! ## Structural theorems -/

/-- Every serialized 8-word chaining value has exact length 32 bytes. -/
theorem words8ToBytes_size (w : Words8) : (words8ToBytes w).size = OUT_LEN := rfl

/-- Unkeyed `hash` always returns a 32-byte digest. -/
theorem hash_size (input : ByteArray) : (hash input).bytes.size = OUT_LEN :=
  words8ToBytes_size _

/-- Keyed `keyedHash` always returns a 32-byte digest. -/
theorem keyedHash_size (key input : ByteArray) : (keyedHash key input).bytes.size = OUT_LEN :=
  words8ToBytes_size _

/-- Key derivation `deriveKey` always returns a 32-byte digest. -/
theorem deriveKey_size (context : String) (material : ByteArray) :
    (deriveKey context material).bytes.size = OUT_LEN :=
  words8ToBytes_size _

/-- Unkeyed BLAKE3 hashing is a pure deterministic function of its input bytes. -/
theorem hash_deterministic (a b : ByteArray) (h : a = b) : hash a = hash b := by
  subst h; rfl

/-- Keyed BLAKE3 hashing is deterministic in `(key, input)`. -/
theorem keyedHash_deterministic (k₁ k₂ a b : ByteArray) (hk : k₁ = k₂) (ha : a = b) :
    keyedHash k₁ a = keyedHash k₂ b := by
  subst hk; subst ha; rfl

/-- BLAKE3 key derivation is deterministic in `(context, material)`. -/
theorem deriveKey_deterministic (c₁ c₂ : String) (m₁ m₂ : ByteArray)
    (hc : c₁ = c₂) (hm : m₁ = m₂) :
    deriveKey c₁ m₁ = deriveKey c₂ m₂ := by
  subst hc; subst hm; rfl

private theorem flatMap_pair_length (xs : List UInt8) (f : UInt8 → Char) (g : UInt8 → Char) :
    (xs.flatMap fun b => [f b, g b]).length = 2 * xs.length := by
  induction xs with
  | nil => simp
  | cons x rest ih =>
    simp only [List.flatMap_cons, List.length_append, List.length_cons, List.length_nil, ih]
    omega

/-- `bytesToHex` produces exactly two hexadecimal characters per input byte. -/
theorem bytesToHex_length (bs : ByteArray) : (bytesToHex bs).length = 2 * bs.size := by
  unfold bytesToHex
  rw [String.length_ofList, flatMap_pair_length]
  rfl

/-- Every 32-byte `Blake3Digest` formats as a 64-character lowercase hex string. -/
theorem toHex_length (d : Blake3Digest) (h : d.bytes.size = OUT_LEN) :
    d.toHex.length = 64 := by
  unfold Blake3Digest.toHex
  rw [bytesToHex_length, h]
  rfl

/-- Unkeyed `hash` always renders to a 64-character hex string. -/
theorem hash_toHex_length (input : ByteArray) : (hash input).toHex.length = 64 :=
  toHex_length (hash input) (hash_size input)

/-- Keyed `keyedHash` always renders to a 64-character hex string. -/
theorem keyedHash_toHex_length (key input : ByteArray) :
    (keyedHash key input).toHex.length = 64 :=
  toHex_length (keyedHash key input) (keyedHash_size key input)

/-- `deriveKey` always renders to a 64-character hex string. -/
theorem deriveKey_toHex_length (context : String) (material : ByteArray) :
    (deriveKey context material).toHex.length = 64 :=
  toHex_length (deriveKey context material) (deriveKey_size context material)

end Crucible.Crypto.Blake3
