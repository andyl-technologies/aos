import Terrane.Nix.Base32

/-!
# Nix store paths

A Nix store path is `<store directory>/<base name>`, and a base name is

```text
<32 base-32 characters>-<name>
/nix/store/7rjj86a15146cq1d3qy068lml7n7ykzm-hello-2.12.1
```

The 32 characters are the *hash part*. Nix identifies a store path by its
hash part alone: a narinfo is requested as `<hash part>.narinfo`, and a
reference is looked up the same way. In a binary-cache tree the base name is
the entry name under `store/` and the hash part is the entry name under
`narinfo/`.

## Rules

* The hash part is exactly 32 characters of the Nix base-32 alphabet.
* The name is 1 to 211 bytes, each one of `A`-`Z`, `a`-`z`, `0`-`9`, `+`,
  `-`, `.`, `_`, `?`, `=`.
* The name is not `.` or `..`, and does not start with `.-` or `..-`.

`parse` accepts exactly the base names that follow these rules, and `base`
writes one. The store directory is not part of a base name. It is a setting
of the cache (`defaultStoreDir` unless configured otherwise), and a full
path is read and written against it with `parseFull` and `full`. The store
directory is compared byte for byte; no normalization is applied.

## What an implementer must do

* Refuse any base name `parse` refuses, wherever one arrives: in a
  narinfo's `StorePath`, in its `References`, in a request path.
* Use the base name unchanged as the entry name under `store/`. It is always
  a valid entry name (`base_validName`), so no escaping exists.

## Theorems

* `stripPrefix_append`, `stripPrefix_sound`: removing a prefix is exact.
* `parse_base`, `base_of_parse`: valid store paths and their base names
  correspond one to one.
* `valid_hash_length`: the hash part of a valid store path is 32 bytes.
* `base_validName`, `hash_validName`: a base name and a hash part are valid
  tree entry names.
* `base_injective`: store paths with one base name are equal.
* `parseFull_full`, `full_of_parseFull`: the same for full paths.
-/

namespace Terrane.Nix

/-- What follows a prefix, or nothing when the text does not start with
it. -/
def stripPrefix : Bytes → Bytes → Option Bytes
  | [], text => some text
  | _ :: _, [] => none
  | first :: more, byte :: rest => if first = byte then stripPrefix more rest else none

/-- A prefix is removed from text that starts with it. -/
theorem stripPrefix_append (start rest : Bytes) : stripPrefix start (start ++ rest) = some rest := by
  induction start with
  | nil => cases rest <;> rfl
  | cons first more ih => simp [stripPrefix, ih]

/-- Whatever `stripPrefix` returns followed the prefix. -/
theorem stripPrefix_sound {start text rest : Bytes} (stripped : stripPrefix start text = some rest) :
    text = start ++ rest := by
  induction start generalizing text with
  | nil =>
    cases text <;> simp only [stripPrefix, Option.some.injEq] at stripped <;> simp [stripped]
  | cons first more ih =>
    cases text with
    | nil => simp [stripPrefix] at stripped
    | cons byte others =>
      simp only [stripPrefix] at stripped
      split at stripped
      · next same => simp [same, ih stripped]
      · simp at stripped

/-- A store path without its store directory: the hash part and the name. -/
structure StorePath where
  /-- The hash part: 32 base-32 characters. -/
  hash : Bytes
  /-- The name: what follows the hash part and its `-`. -/
  name : Bytes
  deriving DecidableEq, Repr

namespace StorePath

/-- The length of a hash part. -/
def hashLength : Nat := 32

/-- The longest name. -/
def maxName : Nat := 211

/-- The byte `-`, which separates the hash part from the name. -/
def dash : UInt8 := 0x2D

/-- The byte `.`. -/
def period : UInt8 := 0x2E

/-- Whether a byte may appear in a name. -/
def nameChar (c : UInt8) : Bool :=
  (0x30 ≤ c && c ≤ 0x39) || (0x41 ≤ c && c ≤ 0x5A) || (0x61 ≤ c && c ≤ 0x7A) ||
    (Ident.ascii "+-._?=").contains c

/-- Whether a name is one of the forms a leading `.` forbids: `.`, `..`,
`.-` and more, `..-` and more. -/
def dotted : Bytes → Bool
  | [first] => first == period
  | first :: second :: rest =>
    first == period && (second == dash || (second == period && (rest.isEmpty || rest.head? == some dash)))
  | [] => false

/-- Whether a name is valid. -/
def validPathName (name : Bytes) : Bool :=
  0 < name.length && name.length ≤ maxName && name.all nameChar && !dotted name

/-- Whether a store path is valid: a 32-character base-32 hash part and a
valid name. -/
def valid (path : StorePath) : Bool :=
  path.hash.length == hashLength && path.hash.all Base32.isChar && validPathName path.name

/-- The base name: `<hash part>-<name>`. -/
def base (path : StorePath) : Bytes :=
  path.hash ++ dash :: path.name

/-- Reads a base name. Accepts exactly the base names of valid store
paths. -/
def parse (text : Bytes) : Option StorePath :=
  let path : StorePath := ⟨text.take hashLength, text.drop (hashLength + 1)⟩
  if (text.drop hashLength).head? = some dash ∧ path.valid = true then some path else none

/-- The store directory of a stock Nix installation. -/
def defaultStoreDir : Bytes := Ident.ascii "/nix/store"

/-- The full path under a store directory. -/
def full (storeDir : Bytes) (path : StorePath) : Bytes :=
  storeDir ++ 0x2F :: path.base

/-- Reads a full path under a store directory. Refuses a path in any other
directory and one with anything below the base name. -/
def parseFull (storeDir : Bytes) (text : Bytes) : Option StorePath :=
  (stripPrefix (storeDir ++ [0x2F]) text).bind parse

/-- The hash part of a valid store path is 32 characters. -/
theorem valid_hash_length {path : StorePath} (isValid : path.valid = true) : path.hash.length = 32 := by
  simp only [valid, Bool.and_eq_true, beq_iff_eq] at isValid
  exact isValid.1.1

/-- Round trip: a valid store path's base name parses back to it. -/
theorem parse_base {path : StorePath} (isValid : path.valid = true) : parse path.base = some path := by
  have sized := valid_hash_length isValid
  have front : (path.hash ++ dash :: path.name).take hashLength = path.hash := List.take_left' sized
  have separator : (path.hash ++ dash :: path.name).drop hashLength = dash :: path.name :=
    List.drop_left' sized
  have back : (path.hash ++ dash :: path.name).drop (hashLength + 1) = path.name := by
    rw [← List.drop_drop, separator]
    rfl
  simp [parse, base, front, separator, back, isValid]

/-- `parse` accepts only base names: the store path it returns is valid and
its base name is the text. -/
theorem base_of_parse {text : Bytes} {path : StorePath} (parsed : parse text = some path) :
    path.base = text ∧ path.valid = true := by
  unfold parse at parsed
  simp only at parsed
  split at parsed
  · next accepted =>
    simp only [Option.some.injEq] at parsed
    subst parsed
    refine ⟨?_, accepted.2⟩
    have separator : text.drop hashLength = dash :: text.drop (hashLength + 1) := by
      rw [← List.drop_drop]
      cases tail : text.drop hashLength with
      | nil => simp [tail] at accepted
      | cons byte rest =>
        have isDash : byte = dash := by simpa [tail] using accepted.1
        simp [isDash]
    simp only [base]
    rw [← separator, List.take_append_drop]
  · simp at parsed

/-- Store paths with the same base name are the same store path. -/
theorem base_injective {first second : StorePath} (firstValid : first.valid = true)
    (secondValid : second.valid = true) (same : first.base = second.base) : first = second := by
  have one := parse_base firstValid
  rw [same, parse_base secondValid] at one
  exact (Option.some.inj one).symm

/-- A base name is a valid tree entry name: it fits in 255 bytes, holds no
`/` and no NUL, and is neither `.` nor `..`. So `store/<base name>` is an
ordinary entry and the tree mounts as the store directory unchanged. -/
theorem base_validName {path : StorePath} (isValid : path.valid = true) : validName path.base = true := by
  have sized := valid_hash_length isValid
  simp only [valid, validPathName, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at isValid
  obtain ⟨⟨_, hashChars⟩, ⟨⟨_, short⟩, nameChars⟩, _⟩ := isValid
  have clean : ∀ c : UInt8, c ∈ path.base → c ≠ 0x2F ∧ c ≠ 0x00 := by
    intro c listed
    simp only [base, List.mem_append, List.mem_cons] at listed
    rcases listed with inHash | isDash | inName
    · have known := hashChars c inHash
      constructor <;> intro same <;> subst same <;> revert known <;> decide
    · subst isDash
      decide
    · have known := nameChars c inName
      constructor <;> intro same <;> subst same <;> revert known <;> decide
  have long : path.base.length = 33 + path.name.length := by simp [base, sized]; omega
  have noSlash : path.base.contains 0x2F = false := by
    simpa using fun listed => (clean 0x2F listed).1 rfl
  have noNul : path.base.contains 0x00 = false := by
    simpa using fun listed => (clean 0x00 listed).2 rfl
  have notDot : path.base ≠ [0x2E] := fun same => by simp [same] at long; omega
  have notDotDot : path.base ≠ [0x2E, 0x2E] := fun same => by simp [same] at long; omega
  simp only [maxName] at short
  simp only [validName, noSlash, noNul, Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne, ne_eq]
  exact ⟨⟨⟨⟨⟨by omega, by omega⟩, by simp⟩, by simp⟩, notDot⟩, notDotDot⟩

/-- A hash part is a valid tree entry name, so `narinfo/<hash part>` is an
ordinary entry too. -/
theorem hash_validName {path : StorePath} (isValid : path.valid = true) : validName path.hash = true := by
  have sized := valid_hash_length isValid
  simp only [valid, Bool.and_eq_true, List.all_eq_true] at isValid
  have hashChars := isValid.1.2
  have noSlash : path.hash.contains 0x2F = false := by
    simpa using fun listed => by
      have known := hashChars 0x2F listed
      revert known
      decide
  have noNul : path.hash.contains 0x00 = false := by
    simpa using fun listed => by
      have known := hashChars 0x00 listed
      revert known
      decide
  have notDot : path.hash ≠ [0x2E] := fun same => by simp [same] at sized
  have notDotDot : path.hash ≠ [0x2E, 0x2E] := fun same => by simp [same] at sized
  simp only [validName, noSlash, noNul, Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne, ne_eq]
  exact ⟨⟨⟨⟨⟨by omega, by omega⟩, by simp⟩, by simp⟩, notDot⟩, notDotDot⟩

/-- Round trip: a valid store path's full path parses back to it. -/
theorem parseFull_full (storeDir : Bytes) {path : StorePath} (isValid : path.valid = true) :
    parseFull storeDir (path.full storeDir) = some path := by
  have split : path.full storeDir = (storeDir ++ [0x2F]) ++ path.base := by simp [full]
  rw [parseFull, split, stripPrefix_append]
  exact parse_base isValid

/-- `parseFull` accepts only full paths under the store directory given. -/
theorem full_of_parseFull {storeDir text : Bytes} {path : StorePath}
    (parsed : parseFull storeDir text = some path) : path.full storeDir = text ∧ path.valid = true := by
  simp only [parseFull, Option.bind_eq_some_iff] at parsed
  obtain ⟨rest, stripped, read⟩ := parsed
  obtain ⟨written, isValid⟩ := base_of_parse read
  refine ⟨?_, isValid⟩
  rw [stripPrefix_sound stripped, full, written]
  simp

end StorePath

end Terrane.Nix
