import Crucible.Crypto.Blake3

/-!
# Exact 4-lane SplitMix64 `StableHasher` and `MaterialHash`

Bit-for-bit executable specification of `StableHasher` / `StableDigest` from
`crates/crucible/crucible-determinism/src/lib.rs` and `MaterialHasher` /
`ContentHash` from `crates/crucible/crucible-engine/src/model/canonical.rs`.

Both Rust types use identical 4-lane state, salts, rotations, byte-chunk
framing, and SplitMix64 finalization. This module preserves type separation
between `StableDigest` (general simulation-state fingerprint) and `MaterialHash`
(canonical execution-model identity).

## Theorems

* `lanesToBytes_size`: every finalized 4-lane output has exact length 32 bytes.
* `finalize_size`, `finish_size`, `finishMaterial_size`: finalized digests
  always have length 32 bytes.
* `deterministic`, `finishMaterial_deterministic`: pure functional determinism.
* `writeTag_eq_writeBytes`: tagging hashes exact UTF-8 bytes with length prefix.
* `toHex_length`: finalized digests format as 64 lowercase hex characters.
-/

namespace Crucible.Crypto.StableHasher

open Crucible.Crypto.Blake3 (bytesToHex bytesOfHex? bytesToHex_length)

/-! ## Constants matching `crucible-determinism` and `crucible-engine` -/

/-- Digest size in bytes (32 = 4 × 8). -/
def DIGEST_LEN : Nat := 32

/-- Initial state for lane 0. -/
def INIT_LANE0 : UInt64 := 0x243f6a8885a308d3
/-- Initial state for lane 1. -/
def INIT_LANE1 : UInt64 := 0x13198a2e03707344
/-- Initial state for lane 2. -/
def INIT_LANE2 : UInt64 := 0xa4093822299f31d0
/-- Initial state for lane 3. -/
def INIT_LANE3 : UInt64 := 0x082efa98ec4e6c89

/-- Per-lane mixing salt multiplier (`0xd6e8feb86659fd93`). -/
def MIX_SALT_STEP : UInt64 := 0xd6e8feb86659fd93

/-- Per-lane mixing multiplier (`0x9e3779b185ebca87`). -/
def MIX_MUL : UInt64 := 0x9e3779b185ebca87

/-- Per-lane finalization salt multiplier (`0x9e3779b97f4a7c15`). -/
def FINAL_SALT_STEP : UInt64 := 0x9e3779b97f4a7c15

/-- SplitMix64 first finalizer multiplier (`0xbf58476d1ce4e5b9`). -/
def FINAL_MUL1 : UInt64 := 0xbf58476d1ce4e5b9

/-- SplitMix64 second finalizer multiplier (`0x94d049bb133111eb`). -/
def FINAL_MUL2 : UInt64 := 0x94d049bb133111eb

/-- Domain prefix used by `crucible-engine/src/model/canonical.rs`. -/
def CONTENT_HASH_DOMAIN_V1 : String := "crucible.content-hash.v1"

/-! ## Typed digests -/

/-- Type-tagged 32-byte digest produced by `StableHasher`. -/
structure StableDigest where
  /-- Exact 32 digest bytes in little-endian lane order. -/
  bytes : ByteArray
  deriving BEq, DecidableEq

/-- Type-tagged 32-byte execution-model material digest (`MaterialHasher`). -/
structure MaterialHash where
  /-- Exact 32 digest bytes in little-endian lane order. -/
  bytes : ByteArray
  deriving BEq, DecidableEq

namespace StableDigest

/-- Renders the digest as a 64-character lowercase hexadecimal string. -/
def toHex (d : StableDigest) : String :=
  bytesToHex d.bytes

/-- Parses a 64-character hexadecimal string into a `StableDigest`. -/
def ofHex? (s : String) : Option StableDigest :=
  match bytesOfHex? s with
  | some bs => if bs.size = DIGEST_LEN then some ⟨bs⟩ else none
  | none => none

end StableDigest

namespace MaterialHash

/-- Renders the material digest as a 64-character lowercase hexadecimal string. -/
def toHex (d : MaterialHash) : String :=
  bytesToHex d.bytes

/-- Parses a 64-character hexadecimal string into a `MaterialHash`. -/
def ofHex? (s : String) : Option MaterialHash :=
  match bytesOfHex? s with
  | some bs => if bs.size = DIGEST_LEN then some ⟨bs⟩ else none
  | none => none

end MaterialHash

instance : Repr StableDigest where
  reprPrec d _ := s!"StableDigest({d.toHex})"

instance : Repr MaterialHash where
  reprPrec d _ := s!"MaterialHash({d.toHex})"

/-! ## Core 4-lane accumulator -/

/-- Left-rotates a 64-bit word by `r` bits (`0 < r < 64`). -/
@[inline]
def rotl64 (x r : UInt64) : UInt64 :=
  (x <<< r) ||| (x >>> (64 - r))

/-- SplitMix64 single-lane finalizer matching `finalize_word` in Rust. -/
@[inline]
def finalizeWord (word : UInt64) : UInt64 :=
  let w := word ^^^ (word >>> 30)
  let w := w * FINAL_MUL1
  let w := w ^^^ (w >>> 27)
  let w := w * FINAL_MUL2
  w ^^^ (w >>> 31)

/-- Mixes one 64-bit word into one lane with the given rotation and salt. -/
@[inline]
def mixLane (lane word salt rotation : UInt64) : UInt64 :=
  let l := lane ^^^ (word + salt)
  let l := (rotl64 l rotation) * MIX_MUL
  l ^^^ (l >>> 33)

/-- Serializes four little-endian 64-bit lanes into an exact 32-byte array. -/
def lanesToBytes (l0 l1 l2 l3 : UInt64) : ByteArray :=
  ByteArray.mk #[
    (l0 &&& 0xFF).toUInt8,
    ((l0 >>> 8) &&& 0xFF).toUInt8,
    ((l0 >>> 16) &&& 0xFF).toUInt8,
    ((l0 >>> 24) &&& 0xFF).toUInt8,
    ((l0 >>> 32) &&& 0xFF).toUInt8,
    ((l0 >>> 40) &&& 0xFF).toUInt8,
    ((l0 >>> 48) &&& 0xFF).toUInt8,
    ((l0 >>> 56) &&& 0xFF).toUInt8,
    (l1 &&& 0xFF).toUInt8,
    ((l1 >>> 8) &&& 0xFF).toUInt8,
    ((l1 >>> 16) &&& 0xFF).toUInt8,
    ((l1 >>> 24) &&& 0xFF).toUInt8,
    ((l1 >>> 32) &&& 0xFF).toUInt8,
    ((l1 >>> 40) &&& 0xFF).toUInt8,
    ((l1 >>> 48) &&& 0xFF).toUInt8,
    ((l1 >>> 56) &&& 0xFF).toUInt8,
    (l2 &&& 0xFF).toUInt8,
    ((l2 >>> 8) &&& 0xFF).toUInt8,
    ((l2 >>> 16) &&& 0xFF).toUInt8,
    ((l2 >>> 24) &&& 0xFF).toUInt8,
    ((l2 >>> 32) &&& 0xFF).toUInt8,
    ((l2 >>> 40) &&& 0xFF).toUInt8,
    ((l2 >>> 48) &&& 0xFF).toUInt8,
    ((l2 >>> 56) &&& 0xFF).toUInt8,
    (l3 &&& 0xFF).toUInt8,
    ((l3 >>> 8) &&& 0xFF).toUInt8,
    ((l3 >>> 16) &&& 0xFF).toUInt8,
    ((l3 >>> 24) &&& 0xFF).toUInt8,
    ((l3 >>> 32) &&& 0xFF).toUInt8,
    ((l3 >>> 40) &&& 0xFF).toUInt8,
    ((l3 >>> 48) &&& 0xFF).toUInt8,
    ((l3 >>> 56) &&& 0xFF).toUInt8
  ]

/-- Reads a little-endian `UInt64` from `bs` starting at `off`, zero-padding
bytes past `bs.size`. -/
@[inline]
def loadU64LE (bs : ByteArray) (off : Nat) : UInt64 :=
  let getB (i : Nat) : UInt64 :=
    if h : i < bs.size then bs[i].toUInt64 else 0
  getB off
    ||| (getB (off + 1) <<< 8)
    ||| (getB (off + 2) <<< 16)
    ||| (getB (off + 3) <<< 24)
    ||| (getB (off + 4) <<< 32)
    ||| (getB (off + 5) <<< 40)
    ||| (getB (off + 6) <<< 48)
    ||| (getB (off + 7) <<< 56)

/-- Deterministic 4-lane SplitMix64 accumulator matching `StableHasher` and
`MaterialHasher`. -/
structure StableHasher where
  lane0 : UInt64
  lane1 : UInt64
  lane2 : UInt64
  lane3 : UInt64
  bytesWritten : UInt64
  deriving DecidableEq, Repr, BEq

namespace StableHasher

/-- Builds an empty `StableHasher` with the standard initial lanes. -/
def new : StableHasher :=
  { lane0 := INIT_LANE0
    lane1 := INIT_LANE1
    lane2 := INIT_LANE2
    lane3 := INIT_LANE3
    bytesWritten := 0 }

/-- Mixes one 64-bit word into all four lanes without updating `bytesWritten`. -/
@[inline]
def mixWord (h : StableHasher) (word : UInt64) : StableHasher :=
  { lane0 := mixLane h.lane0 word 0 13
    lane1 := mixLane h.lane1 word MIX_SALT_STEP 20
    lane2 := mixLane h.lane2 word (2 * MIX_SALT_STEP) 27
    lane3 := mixLane h.lane3 word (3 * MIX_SALT_STEP) 34
    bytesWritten := h.bytesWritten }

/-- Writes one unsigned 64-bit integer in little-endian order. -/
@[inline]
def writeU64 (h : StableHasher) (value : UInt64) : StableHasher :=
  let mixed := h.mixWord value
  { mixed with bytesWritten := mixed.bytesWritten + 8 }

/-- Writes one boolean value as `0` (`false`) or `1` (`true`). -/
@[inline]
def writeBool (h : StableHasher) (value : Bool) : StableHasher :=
  h.writeU64 (if value then 1 else 0)

/-- Writes a length-prefixed byte slice in little-endian 8-byte chunks,
zero-padding any trailing partial chunk. -/
def writeBytes (h : StableHasher) (bytes : ByteArray) : StableHasher :=
  let h0 := h.writeU64 bytes.size.toUInt64
  let fullChunks := bytes.size / 8
  let rem := bytes.size % 8
  let rec loop (idx : Nat) (count : Nat) (acc : StableHasher) : StableHasher :=
    match count with
    | 0 => acc
    | c + 1 =>
      let word := loadU64LE bytes (idx * 8)
      loop (idx + 1) c (acc.mixWord word)
  let h1 := loop 0 fullChunks h0
  let h2 :=
    if rem = 0 then
      h1
    else
      h1.mixWord (loadU64LE bytes (fullChunks * 8))
  { h2 with bytesWritten := h2.bytesWritten + bytes.size.toUInt64 }

/-- Writes a UTF-8 domain-separation tag (length-prefixed). -/
@[inline]
def writeTag (h : StableHasher) (tag : String) : StableHasher :=
  h.writeBytes tag.toUTF8

/-- Writes the lowercase hexadecimal representation of `bytes` as a
length-prefixed byte slice, matching `MaterialHasher::write_hex_bytes`. -/
def writeHexBytes (h : StableHasher) (bytes : ByteArray) : StableHasher :=
  h.writeBytes (bytesToHex bytes).toUTF8

/-- Finalizes the four lanes into raw 32-byte digest bytes. -/
def finalizeBytes (h : StableHasher) : ByteArray :=
  let o0 := finalizeWord (h.lane0 + h.bytesWritten)
  let o1 := finalizeWord (h.lane1 + h.bytesWritten + FINAL_SALT_STEP)
  let o2 := finalizeWord (h.lane2 + h.bytesWritten + 2 * FINAL_SALT_STEP)
  let o3 := finalizeWord (h.lane3 + h.bytesWritten + 3 * FINAL_SALT_STEP)
  lanesToBytes o0 o1 o2 o3

/-- Finishes the stream as a `StableDigest`. -/
def finish (h : StableHasher) : StableDigest :=
  ⟨h.finalizeBytes⟩

/-- Finishes the stream as a `MaterialHash`. -/
def finishMaterial (h : StableHasher) : MaterialHash :=
  ⟨h.finalizeBytes⟩

end StableHasher

/-- Computes `content_hash_from_canonical_material_bytes(domain, material)`
matching `crates/crucible/crucible-engine/src/model/canonical.rs`. -/
def contentHashFromCanonicalMaterial (domain : String) (material : ByteArray) : MaterialHash :=
  StableHasher.new
    |>.writeBytes CONTENT_HASH_DOMAIN_V1.toUTF8
    |>.writeBytes domain.toUTF8
    |>.writeBytes material
    |>.finishMaterial

/-- Computes `content_hash_from_canonical_hex_bytes(domain, bytes)` matching
`crates/crucible/crucible-engine/src/model/canonical.rs`. -/
def contentHashFromCanonicalHexBytes (domain : String) (bytes : ByteArray) : MaterialHash :=
  StableHasher.new
    |>.writeBytes CONTENT_HASH_DOMAIN_V1.toUTF8
    |>.writeBytes domain.toUTF8
    |>.writeHexBytes bytes
    |>.finishMaterial

/-! ## Structural theorems -/

/-- Every serialized 4-lane digest has exact length 32 bytes. -/
theorem lanesToBytes_size (l0 l1 l2 l3 : UInt64) :
    (lanesToBytes l0 l1 l2 l3).size = DIGEST_LEN := rfl

/-- `StableHasher.finalizeBytes` always returns exactly 32 bytes. -/
theorem finalize_size (h : StableHasher) : h.finalizeBytes.size = DIGEST_LEN :=
  lanesToBytes_size _ _ _ _

/-- `StableHasher.finish` always produces a 32-byte `StableDigest`. -/
theorem finish_size (h : StableHasher) : h.finish.bytes.size = DIGEST_LEN :=
  finalize_size h

/-- `StableHasher.finishMaterial` always produces a 32-byte `MaterialHash`. -/
theorem finishMaterial_size (h : StableHasher) : h.finishMaterial.bytes.size = DIGEST_LEN :=
  finalize_size h

/-- `StableHasher.finish` is deterministic in its accumulator state. -/
theorem deterministic (h₁ h₂ : StableHasher) (heq : h₁ = h₂) : h₁.finish = h₂.finish := by
  subst heq; rfl

/-- `StableHasher.finishMaterial` is deterministic in its accumulator state. -/
theorem finishMaterial_deterministic (h₁ h₂ : StableHasher) (heq : h₁ = h₂) :
    h₁.finishMaterial = h₂.finishMaterial := by
  subst heq; rfl

/-- `writeTag` is definitionally `writeBytes` over UTF-8 bytes. -/
theorem writeTag_eq_writeBytes (h : StableHasher) (tag : String) :
    h.writeTag tag = h.writeBytes tag.toUTF8 := rfl

/-- Every finalized `StableDigest` renders to a 64-character lowercase hex string. -/
theorem finish_toHex_length (h : StableHasher) : h.finish.toHex.length = 64 := by
  unfold StableDigest.toHex
  rw [bytesToHex_length, finish_size]
  rfl

/-- Every finalized `MaterialHash` renders to a 64-character lowercase hex string. -/
theorem finishMaterial_toHex_length (h : StableHasher) : h.finishMaterial.toHex.length = 64 := by
  unfold MaterialHash.toHex
  rw [bytesToHex_length, finishMaterial_size]
  rfl

end Crucible.Crypto.StableHasher
