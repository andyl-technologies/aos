import Terrane.Blake3

/-!
# Identifiers

An object's identifier is the BLAKE3 digest of its kind's domain string, one
zero byte, and the object's bytes:

```text
id kind bytes = BLAKE3-256(domain kind ++ [0x00] ++ bytes)

chunk      terrane-chunk-v1
manifest   terrane-manifest-v1
node       terrane-node-v1
commit     terrane-commit-v1
pack       terrane-pack-v1
token      terrane-token-v1
```

The domain string makes the kind part of what is hashed. A domain string
holds no zero byte, so the first zero byte of the hashed input ends it: the
input determines the kind and the object's bytes (`preimage_injective`).
Two objects of different kinds therefore have the same identifier only if
BLAKE3 itself collides, even when their bytes are equal. That is what lets a
store keep every kind in one key space and lets a reader check a body
against the identifier it asked for without being told the kind by the
sender.

## Text form

An identifier is written `blake3:` followed by its 32 bytes as 64 lowercase
hexadecimal digits. The text is ASCII and is held as bytes, like every other
string in the model.

```text
blake3:af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262
```

## What an implementer must do

* Hash with the domain prefix of the object's kind. Never hash an object's
  bytes bare, and never reuse a domain string for another purpose.
* Write identifiers in lowercase. When reading, refuse uppercase digits, a
  missing or different prefix, and any length other than 64 digits
  (`parse`). One identifier then has one text, so texts can be compared and
  used as keys directly.

## Theorems

* `hexDecode_hexEncode`, `hexEncode_of_hexDecode`: hexadecimal text and bytes
  correspond one to one.
* `hexEncode_length`: two digits per byte.
* `id_length`: an identifier is 32 bytes.
* `domain_injective`: distinct kinds have distinct domain strings.
* `domain_no_zero`: no domain string holds a zero byte.
* `preimage_injective`: the hashed input determines the kind and the bytes.
* `idWith_collisionFree`, `id_eq_or_collides`: under any injective hash `h`,
  equal identifiers agree on both kind and bytes; for BLAKE3-256, equal
  identifiers either agree or exhibit an explicit collision between their exact
  preimages.
* `parse_text`, `text_of_parse`: an identifier and its text correspond one to
  one.
* `text_injective`: different 32-byte identifiers have different texts.
-/

namespace Terrane.Ident

/-- The bytes of an ASCII string. -/
def ascii (s : String) : Bytes :=
  s.toList.map fun c => UInt8.ofNat c.toNat

/-! ## Hexadecimal -/

/-- The lowercase hexadecimal digit of a number below 16. -/
def hexDigit (n : Nat) : UInt8 :=
  if n < 10 then UInt8.ofNat (48 + n) else UInt8.ofNat (87 + n)

/-- The number a lowercase hexadecimal digit stands for. -/
def hexValue (c : UInt8) : Option Nat :=
  if 48 ≤ c.toNat ∧ c.toNat ≤ 57 then some (c.toNat - 48)
  else if 97 ≤ c.toNat ∧ c.toNat ≤ 102 then some (c.toNat - 87)
  else none

/-- Bytes as lowercase hexadecimal, two digits per byte, high digit first. -/
def hexEncode : Bytes → Bytes
  | [] => []
  | b :: rest => hexDigit (b.toNat / 16) :: hexDigit (b.toNat % 16) :: hexEncode rest

/-- The bytes a lowercase hexadecimal text denotes. Refuses an odd length and
any character other than `0`-`9` and `a`-`f`. -/
def hexDecode : Bytes → Option Bytes
  | [] => some []
  | [_] => none
  | high :: low :: rest =>
    match hexValue high, hexValue low, hexDecode rest with
    | some h, some l, some bytes => some (UInt8.ofNat (h * 16 + l) :: bytes)
    | _, _, _ => none

/-- A digit is read back as its number. -/
theorem hexValue_hexDigit {n : Nat} (small : n < 16) : hexValue (hexDigit n) = some n := by
  unfold hexDigit
  split
  · have value : (UInt8.ofNat (48 + n)).toNat = 48 + n := by
      rw [UInt8.toNat_ofNat']
      omega
    rw [hexValue, value]
    split
    · congr 1
      omega
    · rename_i outside
      exact absurd ⟨by omega, by omega⟩ outside
  · have value : (UInt8.ofNat (87 + n)).toNat = 87 + n := by
      rw [UInt8.toNat_ofNat']
      omega
    rw [hexValue, value]
    split
    · rename_i inside
      exact absurd inside.2 (by omega)
    · split
      · congr 1
        omega
      · rename_i outside
        exact absurd ⟨by omega, by omega⟩ outside

/-- A character that is read is the digit of its number, which is below 16. -/
theorem hexDigit_of_hexValue {c : UInt8} {n : Nat} (h : hexValue c = some n) :
    hexDigit n = c ∧ n < 16 := by
  have byte := c.toNat_lt
  unfold hexValue at h
  split at h
  · simp only [Option.some.injEq] at h
    subst h
    have same : 48 + (c.toNat - 48) = c.toNat := by omega
    refine ⟨?_, by omega⟩
    rw [hexDigit]
    split
    · rw [same, UInt8.ofNat_toNat]
    · omega
  · split at h
    · simp only [Option.some.injEq] at h
      subst h
      have same : 87 + (c.toNat - 87) = c.toNat := by omega
      refine ⟨?_, by omega⟩
      rw [hexDigit]
      split
      · omega
      · rw [same, UInt8.ofNat_toNat]
    · simp at h

/-- Two digits per byte. -/
theorem hexEncode_length (bytes : Bytes) : (hexEncode bytes).length = 2 * bytes.length := by
  induction bytes with
  | nil => rfl
  | cons b rest ih =>
    simp only [hexEncode, List.length_cons, ih]
    omega

/-- Hexadecimal text is read back as the bytes it was written from. -/
theorem hexDecode_hexEncode (bytes : Bytes) : hexDecode (hexEncode bytes) = some bytes := by
  induction bytes with
  | nil => rfl
  | cons b rest ih =>
    have byte := b.toNat_lt
    have whole : UInt8.ofNat (b.toNat / 16 * 16 + b.toNat % 16) = b := by
      rw [Nat.div_add_mod' b.toNat 16, UInt8.ofNat_toNat]
    simp only [hexEncode, hexDecode, ih, hexValue_hexDigit (by omega : b.toNat / 16 < 16),
      hexValue_hexDigit (by omega : b.toNat % 16 < 16), whole]

/-- Text that is read is exactly the lowercase hexadecimal of the bytes, so
bytes have one text. -/
theorem hexEncode_of_hexDecode : ∀ {text bytes : Bytes}, hexDecode text = some bytes →
    hexEncode bytes = text
  | [], bytes, h => by
    simp only [hexDecode, Option.some.injEq] at h
    subst h
    rfl
  | [_], _, h => by simp [hexDecode] at h
  | high :: low :: rest, bytes, h => by
    simp only [hexDecode] at h
    split at h
    · rename_i h' l' tail readHigh readLow readRest
      simp only [Option.some.injEq] at h
      subst h
      obtain ⟨rfl, highSmall⟩ := hexDigit_of_hexValue readHigh
      obtain ⟨rfl, lowSmall⟩ := hexDigit_of_hexValue readLow
      have value : (UInt8.ofNat (h' * 16 + l')).toNat = h' * 16 + l' := by
        rw [UInt8.toNat_ofNat']
        omega
      have highDigit : (h' * 16 + l') / 16 = h' := by omega
      have lowDigit : (h' * 16 + l') % 16 = l' := by omega
      simp only [hexEncode, value, highDigit, lowDigit, hexEncode_of_hexDecode readRest]
    · simp at h

/-! ## Domains -/

/-- The domain string of each kind. -/
def domain : Kind → Bytes
  | .chunk => ascii "terrane-chunk-v1"
  | .manifest => ascii "terrane-manifest-v1"
  | .node => ascii "terrane-node-v1"
  | .commit => ascii "terrane-commit-v1"
  | .pack => ascii "terrane-pack-v1"
  | .token => ascii "terrane-token-v1"

/-- What is hashed for an object: its kind's domain string, a zero byte, and
its bytes. -/
def preimage (kind : Kind) (bytes : Bytes) : Bytes :=
  domain kind ++ 0x00 :: bytes

/-- The identifier of `bytes` as an object of `kind` under an arbitrary
byte-string hash function `h`. -/
def idWith (h : Bytes → Bytes) : Hash :=
  fun kind bytes => ⟨h (preimage kind bytes)⟩

/-- The identifier of `bytes` as an object of `kind` (BLAKE3-256). -/
def id : Hash :=
  idWith Blake3.hash256

/-- An identifier is 32 bytes. -/
theorem id_length (kind : Kind) (bytes : Bytes) : (id kind bytes).bytes.length = 32 :=
  Blake3.hash256_length _

/-- No domain string holds a zero byte. -/
theorem domain_no_zero (kind : Kind) : (0 : UInt8) ∉ domain kind := by
  cases kind <;> decide

/-- Distinct kinds have distinct domain strings. -/
theorem domain_injective {a b : Kind} (same : domain a = domain b) : a = b := by
  cases a <;> cases b <;> first | rfl | exact absurd same (by decide)

/-- Two strings without a zero byte, each followed by a zero byte and
anything, agree only if the strings agree and what follows agrees. -/
theorem zero_terminated_injective : ∀ {p q x y : Bytes}, (0 : UInt8) ∉ p → (0 : UInt8) ∉ q →
    p ++ 0 :: x = q ++ 0 :: y → p = q ∧ x = y
  | [], [], _, _, _, _, same => by simpa using same
  | [], b :: q, _, _, _, hq, same => by
    simp only [List.nil_append, List.cons_append, List.cons.injEq] at same
    exact absurd (same.1 ▸ List.mem_cons_self) hq
  | a :: p, [], _, _, hp, _, same => by
    simp only [List.nil_append, List.cons_append, List.cons.injEq] at same
    exact absurd (same.1 ▸ List.mem_cons_self) hp
  | a :: p, b :: q, _, _, hp, hq, same => by
    simp only [List.cons_append, List.cons.injEq] at same
    have tail := zero_terminated_injective (fun mem => hp (List.mem_cons_of_mem a mem))
      (fun mem => hq (List.mem_cons_of_mem b mem)) same.2
    exact ⟨by rw [same.1, tail.1], tail.2⟩

/-- The hashed input determines the kind and the object's bytes. No domain
string followed by its zero byte begins another kind's input, whatever the
object's content, so an object of one kind is never hashed as the same input
as an object of another. -/
theorem preimage_injective {k₁ k₂ : Kind} {b₁ b₂ : Bytes}
    (same : preimage k₁ b₁ = preimage k₂ b₂) : k₁ = k₂ ∧ b₁ = b₂ := by
  have split := zero_terminated_injective (domain_no_zero k₁) (domain_no_zero k₂) same
  exact ⟨domain_injective split.1, split.2⟩

/-- Under any injective hash function `h` (`Blake3.HashInjective h`), `idWith h`
is collision-free across all kinds and byte strings. -/
theorem idWith_collisionFree {h : Bytes → Bytes} (inj : Blake3.HashInjective h) :
    CollisionFree (idWith h) := by
  intro k₁ k₂ b₁ b₂ same
  exact preimage_injective (inj (congrArg Digest.bytes same))

/-- Concrete pair-collision dichotomy for `id`: two `(kind, bytes)` pairs with
the same BLAKE3 identifier either agree on both kind and bytes, or their exact
domain-separated preimages collide under `Blake3.hash256`. -/
theorem id_eq_or_collides {k₁ k₂ : Kind} {b₁ b₂ : Bytes}
    (same : id k₁ b₁ = id k₂ b₂) :
    (k₁ = k₂ ∧ b₁ = b₂) ∨ Blake3.Collides Blake3.hash256 (preimage k₁ b₁) (preimage k₂ b₂) := by
  by_cases hPre : preimage k₁ b₁ = preimage k₂ b₂
  · exact .inl (preimage_injective hPre)
  · exact .inr ⟨hPre, congrArg Digest.bytes same⟩

/-! ## Sealed-file ids -/

/-- The domain string of a sealed file's id (`sealed/<aa>/<64-hex>`). Defined
here in the shared identity module so `Terrane.Host.Seal`, `Terrane.Format.Index`,
and `Terrane.Composefs` all agree on the same content identifier. -/
def fileDomain : Bytes := ascii "terrane-file-v1"

/-- What is hashed for a sealed file: `fileDomain`, a zero byte, and the whole
file's bytes. -/
def filePreimage (bytes : Bytes) : Bytes :=
  fileDomain ++ 0x00 :: bytes

/-- The id of a sealed file under an arbitrary byte-string hash function `h`. -/
def fileIdWith (h : Bytes → Bytes) (bytes : Bytes) : Digest :=
  ⟨h (filePreimage bytes)⟩

/-- The id of a sealed file: BLAKE3-256 of `fileDomain`, a zero byte, and the
whole file's bytes. -/
def fileId (bytes : Bytes) : Digest :=
  fileIdWith Blake3.hash256 bytes

/-- A sealed-file id is 32 bytes. -/
theorem fileId_length (bytes : Bytes) : (fileId bytes).bytes.length = 32 :=
  Blake3.hash256_length _

/-- Sealed-file preimages uniquely determine the file's bytes. -/
theorem filePreimage_injective {a b : Bytes} (same : filePreimage a = filePreimage b) :
    a = b :=
  (zero_terminated_injective (by decide) (by decide) same).2

/-- Sealed-file preimages never coincide with any `Ident.preimage kind object`. -/
theorem filePreimage_ne_preimage (kind : Kind) (file object : Bytes) :
    filePreimage file ≠ preimage kind object := by
  intro same
  have domains := (zero_terminated_injective (by decide) (domain_no_zero kind) same).1
  cases kind <;> exact absurd domains (by decide)

/-- Under any injective hash function `h`, `fileIdWith h` is injective. -/
theorem fileIdWith_injective {h : Bytes → Bytes} (inj : Blake3.HashInjective h) {a b : Bytes}
    (same : fileIdWith h a = fileIdWith h b) : a = b :=
  filePreimage_injective (inj (congrArg Digest.bytes same))

/-- Under any injective hash function `h`, `fileIdWith h` is domain-separated
from every `idWith h kind object`. -/
theorem fileIdWith_ne_idWith {h : Bytes → Bytes} (inj : Blake3.HashInjective h)
    (kind : Kind) (file object : Bytes) : fileIdWith h file ≠ idWith h kind object := by
  intro same
  exact filePreimage_ne_preimage kind file object (inj (congrArg Digest.bytes same))

/-- Concrete pair-collision dichotomy for `fileId`: two files with the same
sealed-file id either have equal bytes or their exact `filePreimage`s collide
under `Blake3.hash256`. -/
theorem fileId_eq_or_collides {a b : Bytes} (same : fileId a = fileId b) :
    a = b ∨ Blake3.Collides Blake3.hash256 (filePreimage a) (filePreimage b) := by
  by_cases hPre : filePreimage a = filePreimage b
  · exact .inl (filePreimage_injective hPre)
  · exact .inr ⟨hPre, congrArg Digest.bytes same⟩

/-- Concrete pair-collision dichotomy for `fileId` vs `id`: a sealed-file id
never equals an object id unless their exact preimages collide under
`Blake3.hash256`. -/
theorem fileId_ne_id_or_collides (kind : Kind) (file object : Bytes) :
    fileId file ≠ id kind object ∨
      Blake3.Collides Blake3.hash256 (filePreimage file) (preimage kind object) := by
  by_cases same : fileId file = id kind object
  · exact .inr ⟨filePreimage_ne_preimage kind file object, congrArg Digest.bytes same⟩
  · exact .inl same

/-! ## Text form -/

/-- What every identifier's text begins with. -/
def scheme : Bytes := ascii "blake3:"

/-- The text of an identifier. -/
def text (digest : Digest) : Bytes :=
  scheme ++ hexEncode digest.bytes

/-- The identifier a text denotes. Refuses anything but the scheme followed by
64 lowercase hexadecimal digits. -/
def parse (input : Bytes) : Option Digest :=
  if input.take 7 = scheme then
    match hexDecode (input.drop 7) with
    | some bytes => if bytes.length = 32 then some ⟨bytes⟩ else none
    | none => none
  else none

/-- A 32-byte identifier is read back from its text. -/
theorem parse_text {digest : Digest} (whole : digest.bytes.length = 32) :
    parse (text digest) = some digest := by
  have length : scheme.length = 7 := by decide
  unfold parse text
  rw [List.take_left' length, List.drop_left' length, hexDecode_hexEncode]
  simp only [whole, ↓reduceIte]

/-- Text that is read is exactly the text of the identifier, which is 32
bytes. An identifier has one text. -/
theorem text_of_parse {input : Bytes} {digest : Digest} (h : parse input = some digest) :
    text digest = input ∧ digest.bytes.length = 32 := by
  unfold parse at h
  split at h
  · rename_i lead
    split at h
    · rename_i bytes read
      split at h
      · rename_i whole
        simp only [Option.some.injEq] at h
        subst h
        refine ⟨?_, whole⟩
        rw [text, hexEncode_of_hexDecode read, ← lead, List.take_append_drop]
      · simp at h
    · simp at h
  · simp at h

/-- Different 32-byte identifiers have different texts. -/
theorem text_injective {a b : Digest} (ha : a.bytes.length = 32) (hb : b.bytes.length = 32)
    (same : text a = text b) : a = b := by
  have read := parse_text ha
  rw [same, parse_text hb] at read
  exact (Option.some.inj read).symm

end Terrane.Ident
