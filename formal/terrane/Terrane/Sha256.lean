import Terrane.Base

/-!
# SHA-256

Terrane names its own objects with BLAKE3. SHA-256 appears only where a
foreign format fixes it: the hash of a NAR, a REAPI digest, an OCI blob
digest. This module is the function, written so that the reference executable
runs it.

## What an implementer must do

Use any conforming SHA-256. The definitions below are the algorithm:

* The message is padded with one `0x80` byte, then the fewest zero bytes that
  leave the length 8 short of a multiple of 64, then the message's length in
  bits as 8 big-endian bytes (`pad`).
* The padded message is processed in 64-byte blocks. Each block is read as 16
  big-endian words and extended to a 64-word schedule (`schedule`); 64 steps
  mix the schedule into a working copy of the 8-word state (`step`), which is
  then added to the state word by word (`compress`). All additions are
  modulo 2^32.
* The digest is the final state as 32 big-endian bytes.

A SHA-256 digest never names a Terrane object: it has no `Kind` and is not a
`Digest`'s identity. Modules that carry one say which foreign format it
belongs to.

## Theorems

* `hash_length`: a digest is 32 bytes.
* `pad_length`: the padded message is a whole number of blocks.
-/

namespace Terrane.Sha256

/-- The initial state: the first 32 bits of the fractional parts of the
square roots of the first eight primes. -/
def initial : Array UInt32 :=
  #[0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

/-- The step constants: the first 32 bits of the fractional parts of the cube
roots of the first 64 primes. -/
def k : Array UInt32 :=
  #[0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]

/-- A word rotated right by `n` bits, for `0 < n < 32`. -/
def rotr (x n : UInt32) : UInt32 := (x >>> n) ||| (x <<< (32 - n))

/-! ## Padding -/

/-- The number of zero bytes that follow the `0x80` byte in the padding of a
message of `length` bytes. -/
def zeros (length : Nat) : Nat := (119 - length % 64) % 64

/-- `n` as `width` big-endian bytes, the most significant first. -/
def bigEndian : Nat → Nat → Bytes
  | 0, _ => []
  | width + 1, n => UInt8.ofNat (n / 256 ^ width) :: bigEndian width n

/-- The padded message. -/
def pad (message : Bytes) : Bytes :=
  message ++ 0x80 :: List.replicate (zeros message.length) 0 ++ bigEndian 8 (8 * message.length)

/-! ## Compression -/

/-- The 64-word schedule of the block at `offset`: 16 big-endian words of
input, each later word computed from four earlier ones. -/
def schedule (data : ByteArray) (offset : Nat) : Array UInt32 :=
  let byte (i : Nat) : UInt32 := (data.get! (offset + i)).toUInt32
  let input := (Array.range 16).map fun w =>
    (byte (4 * w) <<< 24) ||| (byte (4 * w + 1) <<< 16) ||| (byte (4 * w + 2) <<< 8) ||| byte (4 * w + 3)

  (List.range 48).foldl
    (fun words i =>
      let w15 := words[i + 1]!
      let w2 := words[i + 14]!
      let s0 := rotr w15 7 ^^^ rotr w15 18 ^^^ (w15 >>> 3)
      let s1 := rotr w2 17 ^^^ rotr w2 19 ^^^ (w2 >>> 10)
      words.push (words[i]! + s0 + words[i + 9]! + s1))
    input

/-- One step: mixes schedule word `i` and constant `i` into the eight working
words. -/
def step (words state : Array UInt32) (i : Nat) : Array UInt32 :=
  let a := state[0]!
  let b := state[1]!
  let c := state[2]!
  let e := state[4]!
  let f := state[5]!
  let g := state[6]!

  let s1 := rotr e 6 ^^^ rotr e 11 ^^^ rotr e 25
  let choice := (e &&& f) ^^^ (~~~e &&& g)
  let t1 := state[7]! + s1 + choice + k[i]! + words[i]!

  let s0 := rotr a 2 ^^^ rotr a 13 ^^^ rotr a 22
  let majority := (a &&& b) ^^^ (a &&& c) ^^^ (b &&& c)
  let t2 := s0 + majority

  #[t1 + t2, a, b, c, state[3]! + t1, e, f, g]

/-- The state after the block at `offset`. -/
def compress (data : ByteArray) (state : Array UInt32) (offset : Nat) : Array UInt32 :=
  let words := schedule data offset
  let mixed := (List.range 64).foldl (step words) state
  (Array.range 8).map fun i => state[i]! + mixed[i]!

/-! ## The digest -/

/-- A word as four big-endian bytes. -/
def wordBytes (w : UInt32) : Bytes :=
  [(w >>> 24).toUInt8, (w >>> 16).toUInt8, (w >>> 8).toUInt8, w.toUInt8]

/-- The SHA-256 digest of `message`: 32 bytes. -/
def hash (message : Bytes) : Bytes :=
  let data : ByteArray := ⟨(pad message).toArray⟩
  let state := (List.range (data.size / 64)).foldl
    (fun state block => compress data state (64 * block))
    initial

  wordBytes state[0]! ++ wordBytes state[1]! ++ wordBytes state[2]! ++ wordBytes state[3]! ++
    wordBytes state[4]! ++ wordBytes state[5]! ++ wordBytes state[6]! ++ wordBytes state[7]!

/-! ## Theorems -/

/-- A digest is 32 bytes, whatever the message. -/
theorem hash_length (message : Bytes) : (hash message).length = 32 := by
  simp [hash, wordBytes]

/-- `bigEndian width n` is `width` bytes. -/
theorem bigEndian_length (width n : Nat) : (bigEndian width n).length = width := by
  induction width with
  | zero => rfl
  | succ width ih => simp [bigEndian, ih]

/-- The padded message is a whole number of 64-byte blocks, so `hash` reads
every byte of it and nothing past its end. -/
theorem pad_length (message : Bytes) : (pad message).length % 64 = 0 := by
  simp only [pad, zeros, List.length_append, List.length_cons, List.length_replicate,
    bigEndian_length]
  omega

/- A proof never needs to run the hash. Keeping it opaque to the elaborator
stops a definitional-equality check from trying. -/
attribute [irreducible] hash

end Terrane.Sha256
