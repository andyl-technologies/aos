import Terrane.Ident
import Terrane.Nar

/-!
# Nix base-32

Nix writes digests in its own base-32. A narinfo names its archive by
`sha256:` and 52 such characters, and a store path's base name starts with
32 of them. The binary-cache surface must write and read this form exactly,
because a stock Nix client compares the texts.

## Format

The alphabet is `0123456789abcdfghijklmnpqrsvwxyz`: the digits and the
lowercase letters without `e`, `o`, `t`, and `u`. A character stands for its
position in the alphabet, 0 to 31.

The digest's bytes are read as one number, *least* significant byte first.
The text is that number in base 32, *most* significant character first, in
`length size = (8 * size + 4) / 5` characters for a digest of `size` bytes.
So the last character holds the low 5 bits of the first byte, and the first
character holds the bits left over at the top: one bit for 32 bytes
(52 characters), none for 20 bytes (32 characters).

```text
bytes  00 00 ... 00 (32 bytes)   0000000000000000000000000000000000000000000000000000
bytes  01 00 ... 00              0000000000000000000000000000000000000000000000000001
bytes  00 00 ... 80              1000000000000000000000000000000000000000000000000000
```

This is neither the alphabet nor the bit order of the common base-32
encodings. An implementer must not substitute a library's base-32.

## What an implementer must do

* Write with `encode`. Read with `decode`, giving the digest size expected.
* Refuse text of any other length, any character outside the alphabet
  (uppercase included), and text whose leftover top bits are not zero. One
  digest then has one text, and texts can be compared and used as keys.

## Theorems

* `value_char`, `char_of_value`: characters and the numbers 0 to 31
  correspond one to one.
* `encode_length`: a digest of `size` bytes has `length size` characters.
* `decode_encode`: an encoded digest decodes to itself.
* `encode_of_decode`: whatever `decode` accepts is the encoding of what it
  returns, so no digest has a second text.
* `encode_injective`: digests of one size with one text are equal.
-/

namespace Terrane.Nix.Base32

/-- The alphabet, in order of value. -/
def alphabet : Bytes := Ident.ascii "0123456789abcdfghijklmnpqrsvwxyz"

/-- The character of a number below 32. -/
def char (digit : Nat) : UInt8 :=
  alphabet.getD digit 0x30

/-- The number a character stands for, or nothing for a byte outside the
alphabet. -/
def value (c : UInt8) : Option Nat :=
  (List.range 32).find? fun digit => char digit = c

/-- Whether a byte is a character of the alphabet. -/
def isChar (c : UInt8) : Bool :=
  (value c).isSome

/-- The number of characters that hold a digest of `size` bytes. -/
def length (size : Nat) : Nat :=
  (8 * size + 4) / 5

/-- The lowest `count` base-32 characters of a number, least significant
first. -/
def encodeLow : Nat → Nat → Bytes
  | 0, _ => []
  | count + 1, number => char (number % 32) :: encodeLow count (number / 32)

/-- The number that characters spell, least significant first. Fails on a
byte outside the alphabet. -/
def decodeLow : Bytes → Option Nat
  | [] => some 0
  | c :: rest =>
    match value c, decodeLow rest with
    | some digit, some number => some (digit + 32 * number)
    | _, _ => none

/-- A digest's text: its bytes as a little-endian number, written in base 32
with the most significant character first. -/
def encode (digest : Bytes) : Bytes :=
  (encodeLow (length digest.length) (Nar.unle digest)).reverse

/-- The digest of `size` bytes that a text denotes. Fails on a wrong length,
on a byte outside the alphabet, and on a number too large for `size` bytes
(a non-zero leftover bit). -/
def decode (size : Nat) (text : Bytes) : Option Bytes :=
  if text.length = length size then
    match decodeLow text.reverse with
    | some number => if number < 256 ^ size then some (Nar.le size number) else none
    | none => none
  else none

/-! ## Characters -/

/-- A number below 32 is read back from its character. -/
theorem value_char {digit : Nat} (small : digit < 32) : value (char digit) = some digit := by
  have all : ∀ d, d < 32 → value (char d) = some d := by decide
  exact all digit small

/-- A character that is read is the character of the number read, and that
number is below 32. -/
theorem char_of_value {c : UInt8} {digit : Nat} (read : value c = some digit) :
    char digit = c ∧ digit < 32 := by
  unfold value at read
  have found := List.find?_some read
  have listed := List.mem_of_find?_eq_some read
  exact ⟨by simpa using found, List.mem_range.mp listed⟩

/-! ## Round trip -/

/-- `encodeLow` gives as many characters as asked. -/
theorem encodeLow_length (count number : Nat) : (encodeLow count number).length = count := by
  induction count generalizing number with
  | zero => rfl
  | succ count ih => simp [encodeLow, ih]

/-- Reading back what `encodeLow` wrote gives the number, reduced to the
characters written. -/
theorem decodeLow_encodeLow (count number : Nat) :
    decodeLow (encodeLow count number) = some (number % 32 ^ count) := by
  induction count generalizing number with
  | zero => simp [encodeLow, decodeLow, Nat.mod_one]
  | succ count ih =>
    simp only [encodeLow, decodeLow, value_char (Nat.mod_lt number (by decide : 0 < 32)), ih]
    rw [Nat.pow_succ, Nat.mul_comm (32 ^ count) 32, Nat.mod_mul]

/-- Whatever `decodeLow` reads is what `encodeLow` writes for the number
read, and that number fits the characters. -/
theorem encodeLow_of_decodeLow {text : Bytes} {number : Nat} (read : decodeLow text = some number) :
    encodeLow text.length number = text ∧ number < 32 ^ text.length := by
  induction text generalizing number with
  | nil =>
    simp only [decodeLow, Option.some.injEq] at read
    subst read
    exact ⟨rfl, by decide⟩
  | cons c rest ih =>
    simp only [decodeLow] at read
    split at read
    · next digit high readDigit readHigh =>
      simp only [Option.some.injEq] at read
      subst read
      obtain ⟨isChar, small⟩ := char_of_value readDigit
      obtain ⟨written, bound⟩ := ih readHigh
      have low : (digit + 32 * high) % 32 = digit := by omega
      have rest' : (digit + 32 * high) / 32 = high := by omega
      refine ⟨by simp [encodeLow, low, rest', isChar, written], ?_⟩
      simp only [List.length_cons, Nat.pow_succ]
      omega
    · simp at read

/-- The characters of a digest hold every bit of it. -/
theorem capacity (size : Nat) : 256 ^ size ≤ 32 ^ length size := by
  have bytes : 256 ^ size = 2 ^ (8 * size) := by rw [Nat.pow_mul]
  have chars : 32 ^ length size = 2 ^ (5 * length size) := by rw [Nat.pow_mul]
  rw [bytes, chars]
  exact Nat.pow_le_pow_right (by decide) (by unfold length; omega)

/-- A digest of `size` bytes has `length size` characters. -/
theorem encode_length (digest : Bytes) : (encode digest).length = length digest.length := by
  simp [encode, encodeLow_length]

/-- Round trip: an encoded digest decodes to itself. -/
theorem decode_encode (digest : Bytes) : decode digest.length (encode digest) = some digest := by
  have fits : Nar.unle digest < 32 ^ length digest.length :=
    Nat.lt_of_lt_of_le (Nar.unle_lt digest) (capacity digest.length)
  simp [decode, encode, encodeLow_length, decodeLow_encodeLow, Nat.mod_eq_of_lt fits, Nar.unle_lt,
    Nar.le_unle]

/-- `decode` accepts only encodings: the digest it returns has the size
asked for, and encoding it gives back the text, every character of it. -/
theorem encode_of_decode {size : Nat} {text digest : Bytes} (read : decode size text = some digest) :
    encode digest = text ∧ digest.length = size := by
  unfold decode at read
  split at read
  · next sized =>
    split at read
    · next number readNumber =>
      split at read
      · next fits =>
        simp only [Option.some.injEq] at read
        subst read
        obtain ⟨written, _⟩ := encodeLow_of_decodeLow readNumber
        rw [List.length_reverse, sized] at written
        simp [encode, Nar.length_le, Nar.unle_le, Nat.mod_eq_of_lt fits, written]
      · simp at read
    · simp at read
  · simp at read

/-- Two digests of one size with the same text are the same digest. -/
theorem encode_injective {first second : Bytes} (sameSize : first.length = second.length)
    (same : encode first = encode second) : first = second := by
  have one := decode_encode first
  rw [same, sameSize, decode_encode second] at one
  exact (Option.some.inj one).symm

end Terrane.Nix.Base32
