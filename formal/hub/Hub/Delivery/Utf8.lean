import Hub.Retention.Text

/-!
# Strict UTF-8

A request target arrives as bytes. Route matching is defined over Unicode
scalar values, so the bytes are decoded exactly once, strictly, before any
routing decision. This module is that decoder and its inverse.

## Design

* **One encoding per scalar value.** `utf8Next` reads the scalar value at the
  front of a byte string. It refuses a continuation byte in lead position, a
  truncated sequence, a sequence whose value fits a shorter form (an overlong
  encoding, including the lead bytes `C0` and `C1`), a surrogate, and a value
  above `10FFFF`. A decoder that accepted an overlong form would give `/`
  (`C0 AF`) or `.` (`C0 AE`) a second spelling that an earlier check on the
  raw bytes did not see.
* **Decoding is total and bounded.** `utf8Decode` reads scalar values until
  the bytes are used up. Every read consumes at least one byte, so the byte
  count bounds the number of reads.
* **`utf8Encode` is the canonical encoding**, the shortest form of each
  scalar value. Decoding it returns the text (`utf8Decode_encode`), which is
  what makes the canonical spelling of a path decode to itself.

## Theorems

* `utf8Next_encodeScalar`: reading the encoding of a scalar value returns it
  and leaves the rest untouched.
* `utf8Decode_encode`: decoding the encoding of scalar values returns them.
* `utf8Next_spec`: a value read is a scalar value, the rest is a suffix of
  the input, and a value below 128 is the first input byte itself.
* `utf8Decode_scalar`: every decoded value is a scalar value.
* `utf8Decode_ascii`: a decoded value below 128 occurs literally in the
  input, so no multi-byte sequence produces an ASCII character.
* `utf8_refuses`: overlong forms, surrogates, values above `10FFFF`, lone
  continuation bytes, and truncated sequences are refused.

Supporting lemmas:

* `mem_utf8Encode`: a byte of an encoding is 128 or above, or is one of the
  encoded values.
* `utf8Encode_append`: the encoding of a concatenation.
* `encodeScalar_last`: an encoding ends in a byte that is the value itself or
  is 128 or above.
* `isCont_low`, `value2_encode`, `value3_encode`, `value4_encode`: the bytes
  of an encoding are continuation bytes that carry the value back.
* `utf8Go_spec`, `utf8Go_encode`, `length_le_utf8Encode`: the bounded reader
  behind `utf8Decode`.
-/

namespace Hub.Delivery

open Hub.Retention (Text)

/-- A byte string. Every element is below 256 in real input; the decoder
refuses larger values. -/
abbrev Bytes := List Nat

/-- A Unicode scalar value: below `110000` and not a surrogate. -/
def isScalar (c : Nat) : Bool :=
  decide (c < 55296) || (decide (57344 ≤ c) && decide (c < 1114112))

/-- A UTF-8 continuation byte, `80` to `BF`. -/
def isCont (b : Nat) : Bool :=
  decide (128 ≤ b) && decide (b < 192)

/-- The value of a two-byte sequence. -/
def value2 (b0 b1 : Nat) : Nat :=
  (b0 - 192) * 64 + (b1 - 128)

/-- The value of a three-byte sequence. -/
def value3 (b0 b1 b2 : Nat) : Nat :=
  (b0 - 224) * 4096 + (b1 - 128) * 64 + (b2 - 128)

/-- The value of a four-byte sequence. -/
def value4 (b0 b1 b2 b3 : Nat) : Nat :=
  (b0 - 240) * 262144 + (b1 - 128) * 4096 + (b2 - 128) * 64 + (b3 - 128)

/-- Reads the scalar value at the front of a byte string: the value and the
bytes after it. Refuses anything that is not the shortest encoding of a
scalar value. -/
def utf8Next : Bytes → Option (Nat × Bytes)
  | [] => none
  | [b0] => if b0 < 128 then some (b0, []) else none
  | [b0, b1] =>
    if b0 < 128 then some (b0, [b1])
    else if 194 ≤ b0 ∧ b0 < 224 ∧ isCont b1 = true then some (value2 b0 b1, [])
    else none
  | [b0, b1, b2] =>
    if b0 < 128 then some (b0, [b1, b2])
    else if 194 ≤ b0 ∧ b0 < 224 ∧ isCont b1 = true then some (value2 b0 b1, [b2])
    else if 224 ≤ b0 ∧ b0 < 240 ∧ isCont b1 = true ∧ isCont b2 = true
        ∧ 2048 ≤ value3 b0 b1 b2 ∧ isScalar (value3 b0 b1 b2) = true then
      some (value3 b0 b1 b2, [])
    else none
  | b0 :: b1 :: b2 :: b3 :: rest =>
    if b0 < 128 then some (b0, b1 :: b2 :: b3 :: rest)
    else if 194 ≤ b0 ∧ b0 < 224 ∧ isCont b1 = true then some (value2 b0 b1, b2 :: b3 :: rest)
    else if 224 ≤ b0 ∧ b0 < 240 ∧ isCont b1 = true ∧ isCont b2 = true
        ∧ 2048 ≤ value3 b0 b1 b2 ∧ isScalar (value3 b0 b1 b2) = true then
      some (value3 b0 b1 b2, b3 :: rest)
    else if 240 ≤ b0 ∧ b0 < 245 ∧ isCont b1 = true ∧ isCont b2 = true ∧ isCont b3 = true
        ∧ 65536 ≤ value4 b0 b1 b2 b3 ∧ isScalar (value4 b0 b1 b2 b3) = true then
      some (value4 b0 b1 b2 b3, rest)
    else none

/-- Reads at most `fuel` scalar values and requires the bytes to be used up.
-/
def utf8Go : Nat → Bytes → Option Text
  | _, [] => some []
  | 0, _ :: _ => none
  | fuel + 1, b :: rest =>
    match utf8Next (b :: rest) with
    | none => none
    | some (c, after) =>
      match utf8Go fuel after with
      | none => none
      | some decoded => some (c :: decoded)

/-- Decodes a whole byte string, or refuses it. Each read consumes a byte, so
the byte count is enough fuel. -/
def utf8Decode (bytes : Bytes) : Option Text :=
  utf8Go bytes.length bytes

/-- The shortest encoding of one scalar value. -/
def encodeScalar (c : Nat) : Bytes :=
  if c < 128 then [c]
  else if c < 2048 then [192 + c / 64, 128 + c % 64]
  else if c < 65536 then [224 + c / 4096, 128 + c / 64 % 64, 128 + c % 64]
  else [240 + c / 262144, 128 + c / 4096 % 64, 128 + c / 64 % 64, 128 + c % 64]

/-- The canonical encoding of a text. -/
def utf8Encode : Text → Bytes
  | [] => []
  | c :: rest => encodeScalar c ++ utf8Encode rest

/-! ## Encoding then decoding -/

/-- The second and later bytes of an encoding are continuation bytes. -/
theorem isCont_low (n : Nat) : isCont (128 + n % 64) = true := by
  simp only [isCont, Bool.and_eq_true, decide_eq_true_eq]
  omega

/-- A two-byte encoding carries its value. -/
theorem value2_encode (c : Nat) : value2 (192 + c / 64) (128 + c % 64) = c := by
  unfold value2
  omega

/-- A three-byte encoding carries its value. -/
theorem value3_encode {c : Nat} (bound : c < 65536) :
    value3 (224 + c / 4096) (128 + c / 64 % 64) (128 + c % 64) = c := by
  unfold value3
  omega

/-- A four-byte encoding carries its value. -/
theorem value4_encode {c : Nat} (bound : c < 1114112) :
    value4 (240 + c / 262144) (128 + c / 4096 % 64) (128 + c / 64 % 64) (128 + c % 64) = c := by
  unfold value4
  omega

/-- Reading the encoding of a scalar value returns the value and leaves the
following bytes untouched. -/
theorem utf8Next_encodeScalar {c : Nat} (scalar : isScalar c = true) (rest : Bytes) :
    utf8Next (encodeScalar c ++ rest) = some (c, rest) := by
  have bounds := scalar
  simp only [isScalar, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at bounds
  by_cases one : c < 128
  · simp only [encodeScalar, one, ↓reduceIte, List.singleton_append]
    match rest with
    | [] => simp [utf8Next, one]
    | [_] => simp [utf8Next, one]
    | [_, _] => simp [utf8Next, one]
    | _ :: _ :: _ :: _ => simp [utf8Next, one]
  · by_cases two : c < 2048
    · simp only [encodeScalar, one, two, ↓reduceIte, List.cons_append, List.nil_append]
      have lead : ¬ 192 + c / 64 < 128 := by omega
      have low : 194 ≤ 192 + c / 64 := by omega
      have high : 192 + c / 64 < 224 := by omega
      match rest with
      | [] => simp [utf8Next, lead, low, high, isCont_low, value2_encode]
      | [_] => simp [utf8Next, lead, low, high, isCont_low, value2_encode]
      | _ :: _ :: _ => simp [utf8Next, lead, low, high, isCont_low, value2_encode]
    · by_cases three : c < 65536
      · simp only [encodeScalar, one, two, three, ↓reduceIte, List.cons_append, List.nil_append]
        have lead : ¬ 224 + c / 4096 < 128 := by omega
        have notTwo : ¬ 224 + c / 4096 < 224 := by omega
        have high : 224 + c / 4096 < 240 := by omega
        have long : 2048 ≤ c := by omega
        match rest with
        | [] =>
          simp [utf8Next, lead, notTwo, high, isCont_low, value3_encode three, long, scalar]
        | _ :: _ =>
          simp [utf8Next, lead, notTwo, high, isCont_low, value3_encode three, long, scalar]
      · simp only [encodeScalar, one, two, three, ↓reduceIte, List.cons_append, List.nil_append]
        have top : c < 1114112 := by omega
        have lead : ¬ 240 + c / 262144 < 128 := by omega
        have notTwo : ¬ 240 + c / 262144 < 224 := by omega
        have notThree : ¬ 240 + c / 262144 < 240 := by omega
        have high : 240 + c / 262144 < 245 := by omega
        have long : 65536 ≤ c := by omega
        simp [utf8Next, lead, notTwo, notThree, high, isCont_low, value4_encode top, long, scalar]

/-- A text is never longer than its encoding. -/
theorem length_le_utf8Encode (value : Text) : value.length ≤ (utf8Encode value).length := by
  induction value with
  | nil => simp [utf8Encode]
  | cons c rest ih =>
    have nonEmpty : 1 ≤ (encodeScalar c).length := by
      simp only [encodeScalar]
      split
      · simp
      · split
        · simp
        · split <;> simp
    simp only [utf8Encode, List.length_append, List.length_cons]
    omega

/-- With enough fuel the bounded reader decodes an encoding. -/
theorem utf8Go_encode {value : Text} (scalars : ∀ c ∈ value, isScalar c = true) :
    ∀ fuel, value.length ≤ fuel → utf8Go fuel (utf8Encode value) = some value := by
  induction value with
  | nil => intro fuel _; cases fuel <;> simp [utf8Encode, utf8Go]
  | cons c rest ih =>
    intro fuel enough
    cases fuel with
    | zero => simp at enough
    | succ fuel =>
      have read := utf8Next_encodeScalar (scalars c (by simp)) (utf8Encode rest)
      have tail := ih (fun d member => scalars d (List.mem_cons_of_mem _ member)) fuel
        (by simp only [List.length_cons] at enough; omega)
      simp only [utf8Encode]
      cases shape : encodeScalar c ++ utf8Encode rest with
      | nil => rw [shape] at read; simp [utf8Next] at read
      | cons b after =>
        rw [shape] at read
        simp only [utf8Go, read, tail]

/-- Decoding the canonical encoding of scalar values returns them. -/
theorem utf8Decode_encode {value : Text} (scalars : ∀ c ∈ value, isScalar c = true) :
    utf8Decode (utf8Encode value) = some value :=
  utf8Go_encode scalars _ (length_le_utf8Encode value)

/-- The encoding of a concatenation is the concatenation of the encodings. -/
theorem utf8Encode_append (a b : Text) : utf8Encode (a ++ b) = utf8Encode a ++ utf8Encode b := by
  induction a with
  | nil => rfl
  | cons c rest ih => simp [utf8Encode, ih]

/-- A byte of an encoding is 128 or above, or is one of the encoded values. -/
theorem mem_utf8Encode {value : Text} {b : Nat} (member : b ∈ utf8Encode value) :
    128 ≤ b ∨ b ∈ value := by
  induction value with
  | nil => simp [utf8Encode] at member
  | cons c rest ih =>
    simp only [utf8Encode, List.mem_append] at member
    rcases member with inHead | inTail
    · simp only [encodeScalar] at inHead
      split at inHead
      · simp only [List.mem_singleton] at inHead
        exact .inr (by simp [inHead])
      · split at inHead
        · simp only [List.mem_cons, List.not_mem_nil, or_false] at inHead
          exact .inl (by omega)
        · split at inHead
          · simp only [List.mem_cons, List.not_mem_nil, or_false] at inHead
            exact .inl (by omega)
          · simp only [List.mem_cons, List.not_mem_nil, or_false] at inHead
            exact .inl (by omega)
    · rcases ih inTail with high | inside
      · exact .inl high
      · exact .inr (List.mem_cons_of_mem _ inside)

/-- The encoding of a value ends in a byte that is the value itself, when it
is below 128, or is 128 or above. -/
theorem encodeScalar_last (c : Nat) :
    ∃ front last, encodeScalar c = front ++ [last] ∧ (last = c ∨ 128 ≤ last) := by
  simp only [encodeScalar]
  split
  · exact ⟨[], c, rfl, .inl rfl⟩
  · split
    · exact ⟨[192 + c / 64], 128 + c % 64, rfl, .inr (by omega)⟩
    · split
      · exact ⟨[224 + c / 4096, 128 + c / 64 % 64], 128 + c % 64, rfl, .inr (by omega)⟩
      · exact ⟨[240 + c / 262144, 128 + c / 4096 % 64, 128 + c / 64 % 64], 128 + c % 64, rfl,
          .inr (by omega)⟩

/-! ## Decoding -/

/-- A value read from the front is a scalar value; the bytes left over are a
suffix of the input; and a value below 128 is the first input byte itself. -/
theorem utf8Next_spec {bytes after : Bytes} {c : Nat} (read : utf8Next bytes = some (c, after)) :
    isScalar c = true ∧ (∀ b ∈ after, b ∈ bytes) ∧ (c < 128 → c ∈ bytes) := by
  have small : ∀ b : Nat, b < 128 → isScalar b = true := by
    intro b bound
    simp only [isScalar, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq]
    omega
  have two : ∀ b0 b1 : Nat, 194 ≤ b0 → b0 < 224 → isCont b1 = true →
      isScalar (value2 b0 b1) = true ∧ ¬ value2 b0 b1 < 128 := by
    intro b0 b1 low high cont
    simp only [isCont, Bool.and_eq_true, decide_eq_true_eq] at cont
    unfold value2
    simp only [isScalar, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq]
    omega
  match bytes with
  | [] => simp [utf8Next] at read
  | [b0] =>
    simp only [utf8Next] at read
    split at read
    · rename_i bound
      simp only [Option.some.injEq, Prod.mk.injEq] at read
      rw [← read.1, ← read.2]
      exact ⟨small b0 bound, by simp, by simp⟩
    · simp at read
  | [b0, b1] =>
    simp only [utf8Next] at read
    split at read
    · rename_i bound
      simp only [Option.some.injEq, Prod.mk.injEq] at read
      rw [← read.1, ← read.2]
      exact ⟨small b0 bound, by simp, by simp⟩
    · split at read
      · rename_i range
        simp only [Option.some.injEq, Prod.mk.injEq] at read
        have facts := two b0 b1 range.1 range.2.1 range.2.2
        rw [← read.1, ← read.2]
        exact ⟨facts.1, by simp, fun bound => absurd bound facts.2⟩
      · simp at read
  | [b0, b1, b2] =>
    simp only [utf8Next] at read
    split at read
    · rename_i bound
      simp only [Option.some.injEq, Prod.mk.injEq] at read
      rw [← read.1, ← read.2]
      exact ⟨small b0 bound, by simp, by simp⟩
    · split at read
      · rename_i range
        simp only [Option.some.injEq, Prod.mk.injEq] at read
        have facts := two b0 b1 range.1 range.2.1 range.2.2
        rw [← read.1, ← read.2]
        exact ⟨facts.1, by simp, fun bound => absurd bound facts.2⟩
      · split at read
        · rename_i range
          simp only [Option.some.injEq, Prod.mk.injEq] at read
          rw [← read.1, ← read.2]
          exact ⟨range.2.2.2.2.2, by simp, fun bound => by omega⟩
        · simp at read
  | b0 :: b1 :: b2 :: b3 :: rest =>
    simp only [utf8Next] at read
    split at read
    · rename_i bound
      simp only [Option.some.injEq, Prod.mk.injEq] at read
      rw [← read.1, ← read.2]
      exact ⟨small b0 bound, fun b member => List.mem_cons_of_mem _ member, by simp⟩
    · split at read
      · rename_i range
        simp only [Option.some.injEq, Prod.mk.injEq] at read
        have facts := two b0 b1 range.1 range.2.1 range.2.2
        rw [← read.1, ← read.2]
        refine ⟨facts.1, ?_, fun bound => absurd bound facts.2⟩
        intro b member
        exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ member)
      · split at read
        · rename_i range
          simp only [Option.some.injEq, Prod.mk.injEq] at read
          rw [← read.1, ← read.2]
          refine ⟨range.2.2.2.2.2, ?_, fun bound => by omega⟩
          intro b member
          exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ member))
        · split at read
          · rename_i range
            simp only [Option.some.injEq, Prod.mk.injEq] at read
            rw [← read.1, ← read.2]
            refine ⟨range.2.2.2.2.2.2, ?_, fun bound => by omega⟩
            intro b member
            exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ (List.mem_cons_of_mem _
              (List.mem_cons_of_mem _ member)))
          · simp at read

/-- Everything the bounded reader decodes is a scalar value, and a decoded
value below 128 occurs literally in the input. -/
theorem utf8Go_spec {fuel : Nat} {bytes : Bytes} {decoded : Text}
    (read : utf8Go fuel bytes = some decoded) :
    (∀ c ∈ decoded, isScalar c = true) ∧ ∀ c ∈ decoded, c < 128 → c ∈ bytes := by
  induction fuel generalizing bytes decoded with
  | zero =>
    cases bytes with
    | nil => simp only [utf8Go, Option.some.injEq] at read; rw [← read]; simp
    | cons b rest => simp [utf8Go] at read
  | succ fuel ih =>
    cases bytes with
    | nil => simp only [utf8Go, Option.some.injEq] at read; rw [← read]; simp
    | cons b rest =>
      simp only [utf8Go] at read
      split at read
      · simp at read
      · rename_i c after next
        split at read
        · simp at read
        · rename_i tail more
          simp only [Option.some.injEq] at read
          have head := utf8Next_spec next
          have later := ih more
          rw [← read]
          refine ⟨?_, ?_⟩
          · intro d member
            rcases List.mem_cons.mp member with same | inside
            · rw [same]; exact head.1
            · exact later.1 d inside
          · intro d member bound
            rcases List.mem_cons.mp member with same | inside
            · rw [same]; exact head.2.2 (by rw [← same]; exact bound)
            · exact head.2.1 d (later.2 d inside bound)

/-- Every decoded value is a scalar value. -/
theorem utf8Decode_scalar {bytes : Bytes} {decoded : Text}
    (read : utf8Decode bytes = some decoded) : ∀ c ∈ decoded, isScalar c = true :=
  (utf8Go_spec read).1

/-- A decoded value below 128 occurs literally in the input: no multi-byte
sequence stands for an ASCII character. -/
theorem utf8Decode_ascii {bytes : Bytes} {decoded : Text}
    (read : utf8Decode bytes = some decoded) : ∀ c ∈ decoded, c < 128 → c ∈ bytes :=
  (utf8Go_spec read).2

/-- The forms a lenient decoder accepts are refused: the overlong slash
`C0 AF`, the overlong dot `E0 80 AE`, an overlong four-byte form, the
surrogate `ED A0 80`, a value above `10FFFF`, a lone continuation byte, and a
truncated sequence. The shortest forms of the boundary values are accepted. -/
theorem utf8_refuses :
    utf8Decode [0xC0, 0xAF] = none ∧ utf8Decode [0xE0, 0x80, 0xAE] = none ∧
      utf8Decode [0xF0, 0x80, 0x80, 0xAF] = none ∧ utf8Decode [0xED, 0xA0, 0x80] = none ∧
      utf8Decode [0xF4, 0x90, 0x80, 0x80] = none ∧ utf8Decode [0x80] = none ∧
      utf8Decode [0xC3] = none ∧ utf8Decode [0xE2, 0x82] = none ∧
      utf8Decode [0xC3, 0xA9] = some [0xE9] ∧ utf8Decode [0xE2, 0x82, 0xAC] = some [0x20AC] ∧
      utf8Decode [0xF4, 0x8F, 0xBF, 0xBF] = some [0x10FFFF] ∧
      utf8Decode [0x2F, 0x61] = some [0x2F, 0x61] := by
  decide

end Hub.Delivery
