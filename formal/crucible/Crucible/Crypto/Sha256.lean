import Crucible.Crypto.Blake3

/-!
# Pure Lean 4 FIPS 180-4 SHA-256 cryptographic hash

Zero-dependency Lean 4 implementation of SHA-256 (32-byte big-endian output)
matching the evidence-authentication digests used across
`crates/crucible/crucible-qemu-shmem/src/shmem/` (`fault_memory_evidence`,
`fault_memory_batch`, `fault_register_evidence`, `fault_instruction_evidence`,
`fault_node`, `fault_event`, and `fault_target_manifest`).

## Specification constants

Initial chaining values (`IV`) and the 64 round constants (`K`) are computed
directly from their FIPS 180-4 mathematical definitions — the fractional parts
of the square roots of the first 8 primes and the cube roots of the first 64
primes scaled by `2^32`.

## Theorems

* `words8ToBytesBE_size`: every 8-word big-endian chaining value serializes to
  32 bytes.
* `hash_size`, `hashDomain_size`: every SHA-256 digest has exact length 32.
* `hash_deterministic`, `hashDomain_deterministic`: pure functional determinism.
* `toHex_length`, `hash_toHex_length`: every 32-byte `Sha256Digest` renders to
  a 64-character lowercase hexadecimal string.
-/

namespace Crucible.Crypto.Sha256

open Crucible.Crypto.Blake3 (Words8 IV byteAt bytesToHex bytesOfHex? bytesToHex_length)

/-! ## Specification constants -/

/-- SHA-256 block size in bytes (64). -/
def BLOCK_LEN : Nat := 64

/-- SHA-256 digest size in bytes (32). -/
def OUT_LEN : Nat := 32

/-- Canonical SHA-256 domain separators matching `crucible-qemu-shmem`. -/
def MEMORY_TRANSLATION_DOMAIN : ByteArray :=
  "crucible.memory-translation.v1".toUTF8.push 0

def MEMORY_MAPPING_DOMAIN : ByteArray :=
  "crucible.memory-mapping.v1".toUTF8.push 0

def MEMORY_DIRTY_PAGES_DOMAIN : ByteArray :=
  "crucible.memory-dirty-pages.v1".toUTF8.push 0

def MEMORY_BOUNDARY_FINGERPRINT_DOMAIN : ByteArray :=
  "crucible.memory-boundary-fingerprint.v1".toUTF8.push 0

def MEMORY_BATCH_PRECONDITION_DOMAIN : ByteArray :=
  "crucible.memory-mutation-batch-precondition.v1".toUTF8.push 0

def MEMORY_BATCH_BEFORE_DOMAIN : ByteArray :=
  "crucible.memory-mutation-batch-before.v1".toUTF8.push 0

def MEMORY_BATCH_AFTER_DOMAIN : ByteArray :=
  "crucible.memory-mutation-batch-after.v1".toUTF8.push 0

def INSTRUCTION_STATE_DOMAIN : ByteArray :=
  "crucible.instruction-state.v1".toUTF8.push 0

def PORT_IO_DOMAIN : ByteArray :=
  "crucible.port-io.v1".toUTF8.push 0

/-! ## Mathematical derivation of the 64 FIPS 180-4 round constants -/

private def isPrimeNat (n : Nat) : Bool :=
  if n < 2 then false
  else
    let rec loop (d : Nat) (fuel : Nat) : Bool :=
      match fuel with
      | 0 => true
      | f + 1 =>
        if d * d > n then true
        else if n % d == 0 then false
        else loop (d + 1) f
    loop 2 n

private def firstPrimes (count : Nat) : Array Nat :=
  let rec loop (candidate : Nat) (acc : Array Nat) (fuel : Nat) : Array Nat :=
    match fuel with
    | 0 => acc
    | f + 1 =>
      if acc.size >= count then acc
      else
        let next := if isPrimeNat candidate then acc.push candidate else acc
        loop (candidate + 1) next f
  loop 2 #[] (count * 20 + 64)

private def icbrt (n : Nat) : Nat :=
  let rec search (lo hi : Nat) (fuel : Nat) : Nat :=
    match fuel with
    | 0 => lo
    | f + 1 =>
      if lo + 1 >= hi then lo
      else
        let mid := (lo + hi) / 2
        if mid * mid * mid <= n then search mid hi f
        else search lo mid f
  search 0 ((1 <<< 36) + 1) 40

/-- Computes `floor(frac(cbrt(p)) * 2^32)` per FIPS 180-4 Section 4.2.2. -/
private def roundConstantForPrime (p : Nat) : UInt32 :=
  let scaled := icbrt (p * (1 <<< 96))
  UInt32.ofNat (scaled % (1 <<< 32))

/-- The 64 FIPS 180-4 SHA-256 round constants derived from the first 64 primes. -/
def K : Array UInt32 :=
  (firstPrimes 64).map roundConstantForPrime

/-! ## Typed digest and big-endian word serialization -/

/-- Type-tagged 32-byte FIPS 180-4 SHA-256 digest. -/
structure Sha256Digest where
  bytes : ByteArray
  deriving DecidableEq, BEq

namespace Sha256Digest

/-- All-zero 32-byte digest placeholder. -/
def zero : Sha256Digest :=
  ⟨ByteArray.mk (Array.replicate OUT_LEN 0)⟩

/-- Lowercase 64-character hexadecimal encoding. -/
def toHex (d : Sha256Digest) : String :=
  bytesToHex d.bytes

/-- Parses a 64-character hexadecimal SHA-256 digest. -/
def ofHex? (s : String) : Option Sha256Digest :=
  match bytesOfHex? s with
  | some bs => if bs.size == OUT_LEN then some ⟨bs⟩ else none
  | none => none

end Sha256Digest

instance : Repr Sha256Digest where
  reprPrec d _ := s!"Sha256Digest({d.toHex})"

/-- Loads one big-endian 32-bit word from `bs` at byte offset `off`. -/
private def loadBE32 (bs : ByteArray) (off : Nat) : UInt32 :=
  let b0 := (byteAt bs off).toUInt32
  let b1 := (byteAt bs (off + 1)).toUInt32
  let b2 := (byteAt bs (off + 2)).toUInt32
  let b3 := (byteAt bs (off + 3)).toUInt32
  (b0 <<< 24) ||| (b1 <<< 16) ||| (b2 <<< 8) ||| b3

/-- Serializes an 8-word SHA-256 chaining value into 32 big-endian bytes. -/
def words8ToBytesBE (w : Words8) : ByteArray :=
  let b := fun (x : UInt32) (shift : UInt32) => ((x >>> shift) &&& 0xFF).toUInt8
  ByteArray.mk #[
    b w.w0 24, b w.w0 16, b w.w0 8, b w.w0 0,
    b w.w1 24, b w.w1 16, b w.w1 8, b w.w1 0,
    b w.w2 24, b w.w2 16, b w.w2 8, b w.w2 0,
    b w.w3 24, b w.w3 16, b w.w3 8, b w.w3 0,
    b w.w4 24, b w.w4 16, b w.w4 8, b w.w4 0,
    b w.w5 24, b w.w5 16, b w.w5 8, b w.w5 0,
    b w.w6 24, b w.w6 16, b w.w6 8, b w.w6 0,
    b w.w7 24, b w.w7 16, b w.w7 8, b w.w7 0
  ]

/-! ## FIPS 180-4 SHA-256 bit operations, message schedule, and compression -/

private def rotr32 (x n : UInt32) : UInt32 :=
  (x >>> n) ||| (x <<< (32 - n))

private def ch (x y z : UInt32) : UInt32 :=
  (x &&& y) ^^^ ((~~~x) &&& z)

private def maj (x y z : UInt32) : UInt32 :=
  (x &&& y) ^^^ (x &&& z) ^^^ (y &&& z)

private def bigSigma0 (x : UInt32) : UInt32 :=
  rotr32 x 2 ^^^ rotr32 x 13 ^^^ rotr32 x 22

private def bigSigma1 (x : UInt32) : UInt32 :=
  rotr32 x 6 ^^^ rotr32 x 11 ^^^ rotr32 x 25

private def smallSigma0 (x : UInt32) : UInt32 :=
  rotr32 x 7 ^^^ rotr32 x 18 ^^^ (x >>> 3)

private def smallSigma1 (x : UInt32) : UInt32 :=
  rotr32 x 17 ^^^ rotr32 x 19 ^^^ (x >>> 10)

/-- Expands one 64-byte block into the 64-word SHA-256 message schedule. -/
private def expandSchedule (block : ByteArray) (offset : Nat) : Array UInt32 :=
  let rec initW (i : Nat) (acc : Array UInt32) : Array UInt32 :=
    if i >= 16 then acc
    else initW (i + 1) (acc.push (loadBE32 block (offset + i * 4)))
  let w16 := initW 0 (Array.mkEmpty 64)
  let rec extendW (i : Nat) (acc : Array UInt32) : Array UInt32 :=
    if i >= 64 then acc
    else
      let s0 := smallSigma0 (acc.getD (i - 15) 0)
      let s1 := smallSigma1 (acc.getD (i - 2) 0)
      let wi := acc.getD (i - 16) 0 + s0 + acc.getD (i - 7) 0 + s1
      extendW (i + 1) (acc.push wi)
  extendW 16 w16

/-- Compresses one 64-byte block into chaining value `cv`. -/
private def compressBlock (cv : Words8) (padded : ByteArray) (offset : Nat) : Words8 :=
  let w := expandSchedule padded offset
  let rec rounds (i : Nat) (a b c d e f g h : UInt32) : Words8 :=
    if i >= 64 then
      { w0 := cv.w0 + a
        w1 := cv.w1 + b
        w2 := cv.w2 + c
        w3 := cv.w3 + d
        w4 := cv.w4 + e
        w5 := cv.w5 + f
        w6 := cv.w6 + g
        w7 := cv.w7 + h }
    else
      let t1 := h + bigSigma1 e + ch e f g + K.getD i 0 + w.getD i 0
      let t2 := bigSigma0 a + maj a b c
      rounds (i + 1) (t1 + t2) a b c (d + t1) e f g
  rounds 0 cv.w0 cv.w1 cv.w2 cv.w3 cv.w4 cv.w5 cv.w6 cv.w7

/-- Applies FIPS 180-4 padding (`0x80`, zero bytes, 64-bit big-endian bit length). -/
private def padMessage (input : ByteArray) : ByteArray :=
  let lenBytes := input.size
  let bitLen : UInt64 := (lenBytes * 8).toUInt64
  let rem := (lenBytes + 1) % BLOCK_LEN
  let zeroCount :=
    if rem <= 56 then 56 - rem
    else BLOCK_LEN + 56 - rem
  let withOne := input.push 0x80
  let withZeros := withOne ++ ByteArray.mk (Array.replicate zeroCount 0)
  let lenTrailer := ByteArray.mk #[
    ((bitLen >>> 56) &&& 0xFF).toUInt8,
    ((bitLen >>> 48) &&& 0xFF).toUInt8,
    ((bitLen >>> 40) &&& 0xFF).toUInt8,
    ((bitLen >>> 32) &&& 0xFF).toUInt8,
    ((bitLen >>> 24) &&& 0xFF).toUInt8,
    ((bitLen >>> 16) &&& 0xFF).toUInt8,
    ((bitLen >>> 8) &&& 0xFF).toUInt8,
    (bitLen &&& 0xFF).toUInt8
  ]
  withZeros ++ lenTrailer

private def hashWords (input : ByteArray) : Words8 :=
  let padded := padMessage input
  let numBlocks := padded.size / BLOCK_LEN
  let rec loop (idx : Nat) (cv : Words8) : Words8 :=
    if idx >= numBlocks then cv
    else loop (idx + 1) (compressBlock cv padded (idx * BLOCK_LEN))
  loop 0 IV

/-! ## Public SHA-256 API -/

/-- Computes the standard 32-byte FIPS 180-4 SHA-256 digest of `input`. -/
def hash (input : ByteArray) : Sha256Digest :=
  ⟨words8ToBytesBE (hashWords input)⟩

/-- Computes the domain-separated 32-byte SHA-256 digest `SHA-256(domain || payload)`. -/
def hashDomain (domain payload : ByteArray) : Sha256Digest :=
  hash (domain ++ payload)

/-! ## Structural theorems -/

/-- Every serialized 8-word big-endian chaining value has exact length 32 bytes. -/
theorem words8ToBytesBE_size (w : Words8) : (words8ToBytesBE w).size = OUT_LEN := rfl

/-- `hash` always returns a 32-byte digest. -/
theorem hash_size (input : ByteArray) : (hash input).bytes.size = OUT_LEN :=
  words8ToBytesBE_size _

/-- `hashDomain` always returns a 32-byte digest. -/
theorem hashDomain_size (domain payload : ByteArray) :
    (hashDomain domain payload).bytes.size = OUT_LEN :=
  hash_size _

/-- SHA-256 hashing is a pure deterministic function of its input bytes. -/
theorem hash_deterministic (a b : ByteArray) (h : a = b) : hash a = hash b := by
  subst h; rfl

/-- Domain-separated SHA-256 hashing is deterministic in `(domain, payload)`. -/
theorem hashDomain_deterministic (d₁ d₂ p₁ p₂ : ByteArray) (hd : d₁ = d₂) (hp : p₁ = p₂) :
    hashDomain d₁ p₁ = hashDomain d₂ p₂ := by
  subst hd; subst hp; rfl

/-- Every 32-byte `Sha256Digest` formats as a 64-character lowercase hex string. -/
theorem toHex_length (d : Sha256Digest) (h : d.bytes.size = OUT_LEN) :
    d.toHex.length = 64 := by
  unfold Sha256Digest.toHex
  rw [bytesToHex_length, h]
  rfl

/-- `hash` always renders to a 64-character hex string. -/
theorem hash_toHex_length (input : ByteArray) : (hash input).toHex.length = 64 :=
  toHex_length (hash input) (hash_size input)

/-- `hashDomain` always renders to a 64-character hex string. -/
theorem hashDomain_toHex_length (domain payload : ByteArray) :
    (hashDomain domain payload).toHex.length = 64 :=
  toHex_length (hashDomain domain payload) (hashDomain_size domain payload)

end Crucible.Crypto.Sha256
