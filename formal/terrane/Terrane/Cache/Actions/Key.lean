import Terrane.Cache.Layout

/-!
# GitHub Actions cache keys as paths

A cache key is whatever bytes a workflow wrote: it may hold `/`, start with
`.`, and be up to 512 bytes long. An entry name may be none of these. This
module turns a key into a short path of valid entry names, and back.

## The encoding

1. Escape. Each of the bytes `/`, `%`, NUL, `.`, and line feed becomes `%`
   and two lowercase hexadecimal digits (`%2f`, `%25`, `%00`, `%2e`, `%0a`).
   Every other byte stands for itself. The escaped text holds no `/`, NUL,
   `.`, or line feed.
2. Split. The escaped text is cut into pieces of 200 bytes; the last piece
   holds what is left and is 1 to 200 bytes for a non-empty key. The last
   piece gets a `.` appended.

The pieces are the names of the path, under the version directory: every
piece but the last is a directory, and the last is the archive file. A key of
at most 512 bytes gives at most 8 names. Because only the last name ends in
`.` and no other name holds one, no key's path runs through another key's
file, so the two can never ask one name to be both a file and a directory.

A gateway computes the path with `keyPath` and recovers a key from a path
with `decodeKey`. Restore-key matching is done on recovered keys, never on
names: the escaped form of a prefix is not always a prefix of the escaped
form.

## Theorems

* `unescape_escape`, `readNames_keyNames`, `decodeKey_keyPath`: a key is
  recovered from its path.
* `keyPath_injective`, `keyPath_prefix`: different keys have different
  paths, and neither path is a prefix of the other.
* `keyPath_valid`: every name of a non-empty key's path is a valid entry
  name.
* `keyPath_length`: a key of at most 512 bytes has a path of at most 8
  names.
* `keyPath_clean`: no name of a path holds `/` or a line feed.
-/

namespace Terrane.Cache.Actions

/-! ## Escaping -/

/-- The escaped form of one byte. -/
def escByte (b : UInt8) : Bytes :=
  if b = 0x2F then [0x25, 0x32, 0x66]
  else if b = 0x25 then [0x25, 0x32, 0x35]
  else if b = 0x00 then [0x25, 0x30, 0x30]
  else if b = 0x2E then [0x25, 0x32, 0x65]
  else if b = 0x0A then [0x25, 0x30, 0x61]
  else if b = 0x0D then [0x25, 0x30, 0x64]
  else [b]

/-- The escaped form of a key. -/
def escape (key : Bytes) : Bytes :=
  key.flatMap escByte

/-- The byte two hexadecimal digits after `%` stand for. Only the six
escapes `escByte` writes are accepted. -/
def escaped (high low : UInt8) : Option UInt8 :=
  if high = 0x32 ∧ low = 0x66 then some 0x2F
  else if high = 0x32 ∧ low = 0x35 then some 0x25
  else if high = 0x30 ∧ low = 0x30 then some 0x00
  else if high = 0x32 ∧ low = 0x65 then some 0x2E
  else if high = 0x30 ∧ low = 0x61 then some 0x0A
  else if high = 0x30 ∧ low = 0x64 then some 0x0D
  else none

/-- Where the reader of escaped text stands. -/
inductive Reading where
  /-- Between bytes. -/
  | plain
  /-- After `%`. -/
  | percent
  /-- After `%` and the first digit. -/
  | digit (high : UInt8)

/-- Reads escaped text from a state. A byte that should have been escaped,
an unknown escape, and text that ends inside an escape are refused. -/
def unescapeFrom : Reading → Bytes → Option Bytes
  | .plain, [] => some []
  | .percent, [] => none
  | .digit _, [] => none
  | .plain, b :: rest =>
    if b = 0x25 then unescapeFrom .percent rest
    else if b = 0x2F ∨ b = 0x00 ∨ b = 0x2E ∨ b = 0x0A ∨ b = 0x0D then none
    else (unescapeFrom .plain rest).map (b :: ·)
  | .percent, high :: rest => unescapeFrom (.digit high) rest
  | .digit high, low :: rest =>
    (escaped high low).bind fun b => (unescapeFrom .plain rest).map (b :: ·)

/-- The key an escaped text stands for. -/
def unescape (text : Bytes) : Option Bytes :=
  unescapeFrom .plain text

/-- One escaped byte is read back. -/
theorem unescapeFrom_escByte (b : UInt8) (rest : Bytes) :
    unescapeFrom .plain (escByte b ++ rest) = (unescapeFrom .plain rest).map (b :: ·) := by
  unfold escByte
  split
  · next h => subst h; rfl
  · split
    · next h => subst h; rfl
    · split
      · next h => subst h; rfl
      · split
        · next h => subst h; rfl
        · split
          · next h => subst h; rfl
          · split
            · next h => subst h; rfl
            · next slash percent nul dot feed cr =>
              simp [unescapeFrom, slash, percent, nul, dot, feed, cr]

/-- A key is read back from its escaped form. -/
theorem unescape_escape (key : Bytes) : unescape (escape key) = some key := by
  unfold unescape escape
  induction key with
  | nil => rfl
  | cons b rest ih => simp [List.flatMap_cons, unescapeFrom_escByte, ih]

/-- Escaping is injective. -/
theorem escape_injective {first second : Bytes} (same : escape first = escape second) :
    first = second := by
  have read := unescape_escape first
  rw [same, unescape_escape] at read
  exact (Option.some.inj read).symm

/-- Escaped text holds none of the bytes a name must avoid, and no `.`,
line feed, or carriage return. -/
theorem escape_clean (key : Bytes) :
    ∀ c ∈ escape key, c ≠ 0x2F ∧ c ≠ 0x00 ∧ c ≠ 0x2E ∧ c ≠ 0x0A ∧ c ≠ 0x0D := by
  intro c mem
  obtain ⟨b, _, inByte⟩ := List.mem_flatMap.mp mem
  unfold escByte at inByte
  repeat' split at inByte
  all_goals first
    | (simp only [List.mem_cons, List.not_mem_nil, or_false] at inByte
       rcases inByte with rfl | rfl | rfl <;> decide)
    | (simp only [List.mem_cons, List.not_mem_nil, or_false] at inByte
       subst inByte
       exact ⟨by assumption, by assumption, by assumption, by assumption, by assumption⟩)

/-- An escaped byte is one to three bytes. -/
theorem escByte_length (b : UInt8) : 1 ≤ (escByte b).length ∧ (escByte b).length ≤ 3 := by
  unfold escByte
  repeat' split
  all_goals simp

/-- Escaped text is at most three times as long as the key. -/
theorem escape_length (key : Bytes) : (escape key).length ≤ 3 * key.length := by
  unfold escape
  induction key with
  | nil => exact Nat.le_refl _
  | cons b rest ih =>
    have one := (escByte_length b).2
    simp only [List.flatMap_cons, List.length_append, List.length_cons]
    omega

/-- A non-empty key has non-empty escaped text. -/
theorem escape_ne_nil {key : Bytes} (nonempty : key ≠ []) : escape key ≠ [] := by
  cases key with
  | nil => exact absurd rfl nonempty
  | cons b rest =>
    have one := (escByte_length b).1
    intro empty
    have length := congrArg List.length empty
    simp only [escape, List.flatMap_cons, List.length_append, List.length_nil] at length
    omega

/-! ## Splitting into names -/

/-- The number of escaped bytes in every name but the last. -/
def pieceSize : Nat := 200

/-- The names of an escaped text: pieces of `pieceSize` bytes, the last one
with `.` appended. -/
def keyNames (text : Bytes) : Path :=
  if text.length ≤ pieceSize then [text ++ [0x2E]]
  else text.take pieceSize :: keyNames (text.drop pieceSize)
termination_by text.length
decreasing_by
  simp only [List.length_drop, pieceSize] at *
  omega

/-- The escaped text a list of names stands for: the names joined, with the
last name's final `.` removed. Refuses an empty list and a last name that
does not end in `.`. -/
def readNames : Path → Option Bytes
  | [] => none
  | name :: rest =>
    match rest with
    | [] => if name.getLast? = some 0x2E then some name.dropLast else none
    | _ :: _ => (readNames rest).map (name ++ ·)

/-- An escaped text is read back from its names. -/
theorem readNames_keyNames (text : Bytes) : readNames (keyNames text) = some text := by
  fun_induction keyNames text with
  | case1 text small => simp [readNames]
  | case2 text large ih =>
    cases names : keyNames (List.drop pieceSize text) with
    | nil => simp [names, readNames] at ih
    | cons first others =>
      rw [names] at ih
      show (readNames (first :: others)).map (List.take pieceSize text ++ ·) = some text
      rw [ih]
      simp

/-- A text's names are never an empty list. -/
theorem keyNames_ne_nil (text : Bytes) : keyNames text ≠ [] := by
  intro empty
  have read := readNames_keyNames text
  rw [empty] at read
  cases read

/-- A text of `n` bytes has at most `n / 200 + 1` names. -/
theorem keyNames_length (text : Bytes) : (keyNames text).length ≤ text.length / pieceSize + 1 := by
  fun_induction keyNames text with
  | case1 text small => simp
  | case2 text large ih =>
    simp only [List.length_cons, List.length_drop, pieceSize] at *
    omega

/-- Every name of a non-empty text without `/`, NUL, or `.` is a valid entry
name. -/
theorem keyNames_valid {text : Bytes} (nonempty : text ≠ [])
    (clean : ∀ c ∈ text, c ≠ 0x2F ∧ c ≠ 0x00 ∧ c ≠ 0x2E) :
    ∀ name ∈ keyNames text, validName name = true := by
  fun_induction keyNames text with
  | case1 text small =>
    intro name mem
    simp only [List.mem_singleton] at mem
    subst mem
    simp only [pieceSize] at small
    refine validName_of (by simp) (by simp only [List.length_append, List.length_singleton]; omega)
      (fun c inName => ?_) ?_
    · rcases List.mem_append.mp inName with inText | last
      · exact ⟨(clean c inText).1, (clean c inText).2.1⟩
      · simp only [List.mem_singleton] at last
        subst last
        decide
    · cases text with
      | nil => exact absurd rfl nonempty
      | cons first rest =>
        simp only [List.cons_append, List.head?_cons, ne_eq, Option.some.injEq]
        exact (clean first List.mem_cons_self).2.2
  | case2 text large ih =>
    intro name mem
    simp only [pieceSize] at large
    rcases List.mem_cons.mp mem with first | later
    · subst first
      refine validName_of (by simp only [List.length_take, pieceSize]; omega)
        (by simp only [List.length_take, pieceSize]; omega) (fun c inName => ?_) ?_
      · have inText := List.mem_of_mem_take inName
        exact ⟨(clean c inText).1, (clean c inText).2.1⟩
      · cases text with
        | nil => exact absurd rfl nonempty
        | cons first rest =>
          simp only [pieceSize, List.take_succ_cons, List.head?_cons, ne_eq, Option.some.injEq]
          exact (clean first List.mem_cons_self).2.2
    · refine ih (fun empty => ?_) (fun c inRest => clean c (List.mem_of_mem_drop inRest)) name later
      have length := congrArg List.length empty
      simp only [List.length_drop, List.length_nil, pieceSize] at length
      omega

/-- The names of two texts without `.`: if one list is a prefix of the other,
the texts are equal. Only a last name ends in `.`, so a path never continues
past another path's end. -/
theorem keyNames_prefix {first second : Bytes} (cleanFirst : 0x2E ∉ first)
    (cleanSecond : 0x2E ∉ second) (starts : keyNames first <+: keyNames second) :
    first = second := by
  fun_induction keyNames first generalizing second with
  | case1 first small =>
    rw [keyNames.eq_1 second] at starts
    split at starts
    · have heads := (List.cons_prefix_cons.mp starts).1
      exact List.append_cancel_right heads
    · have heads := (List.cons_prefix_cons.mp starts).1
      have inTake : (0x2E : UInt8) ∈ List.take pieceSize second := by
        rw [← heads]
        simp
      exact absurd (List.mem_of_mem_take inTake) cleanSecond
  | case2 first large ih =>
    rw [keyNames.eq_1 second] at starts
    split at starts
    · have heads := (List.cons_prefix_cons.mp starts).1
      have inTake : (0x2E : UInt8) ∈ List.take pieceSize first := by
        rw [heads]
        simp
      exact absurd (List.mem_of_mem_take inTake) cleanFirst
    · obtain ⟨heads, tails⟩ := List.cons_prefix_cons.mp starts
      have rest := ih (fun mem => cleanFirst (List.mem_of_mem_drop mem))
        (fun mem => cleanSecond (List.mem_of_mem_drop mem)) tails
      rw [← List.take_append_drop pieceSize first, ← List.take_append_drop pieceSize second, heads,
        rest]

/-! ## Keys -/

/-- Lowercases an ASCII uppercase byte (`A`-`Z` → `a`-`z`), leaving every
other byte unchanged. -/
def lowerAscii (b : UInt8) : UInt8 :=
  if 0x41 ≤ b && b ≤ 0x5A then b + 0x20 else b

/-- Normalizes a cache key or restore key for case-insensitive matching by
lowercasing ASCII `A`-`Z` to `a`-`z`. -/
def normalizeKey (key : Bytes) : Bytes :=
  key.map lowerAscii

/-- Lowercasing ASCII twice changes nothing after the first pass. -/
theorem lowerAscii_idempotent (b : UInt8) : lowerAscii (lowerAscii b) = lowerAscii b := by
  unfold lowerAscii
  by_cases h : (0x41 ≤ b && b ≤ 0x5A) = true
  · simp only [h, ↓reduceIte]
    have h1 : 0x41 ≤ b.toNat := (Bool.and_eq_true _ _ ▸ h).1 |> of_decide_eq_true
    have h2 : b.toNat ≤ 0x5A := (Bool.and_eq_true _ _ ▸ h).2 |> of_decide_eq_true
    have hsum : (b + 0x20).toNat = b.toNat + 0x20 := by
      simp [UInt8.toNat_add]
      omega
    have hnot : (0x41 ≤ b + 0x20 && b + 0x20 ≤ 0x5A) = false := by
      have hgt : ¬ (b + 0x20 ≤ 0x5A) := by
        rw [UInt8.le_iff_toNat_le, hsum]
        have : (0x5A : UInt8).toNat = 0x5A := rfl
        omega
      simp [hgt]
    simp [hnot]
  · simp [h]

/-- Lowercasing never creates or removes a comma (`0x2C`). -/
theorem lowerAscii_eq_comma (b : UInt8) : (lowerAscii b = 0x2C) ↔ (b = 0x2C) := by
  unfold lowerAscii
  by_cases h : (0x41 ≤ b && b ≤ 0x5A) = true
  · simp only [h, ↓reduceIte]
    have h1 : 0x41 ≤ b.toNat := (Bool.and_eq_true _ _ ▸ h).1 |> of_decide_eq_true
    have h2 : b.toNat ≤ 0x5A := (Bool.and_eq_true _ _ ▸ h).2 |> of_decide_eq_true
    have hsum : (b + 0x20).toNat = b.toNat + 0x20 := by
      simp [UInt8.toNat_add]
      omega
    constructor <;> intro eq <;> have hval := congrArg UInt8.toNat eq <;> simp [hsum] at hval <;> omega
  · simp [h]

/-- `normalizeKey` is idempotent. -/
theorem normalizeKey_idempotent (key : Bytes) : normalizeKey (normalizeKey key) = normalizeKey key := by
  simp [normalizeKey, List.map_map, Function.comp_def, lowerAscii_idempotent]

/-- `normalizeKey` preserves byte length. -/
theorem normalizeKey_length (key : Bytes) : (normalizeKey key).length = key.length := by
  simp [normalizeKey]

/-- A key the service accepts: 1 to 512 bytes, containing no comma (`,`,
`0x2C`), per GitHub Actions Cache rules. -/
def validKey (key : Bytes) : Bool :=
  decide (0 < key.length) && decide (key.length ≤ 512) && !key.contains 0x2C

/-- Normalization preserves key validity. -/
theorem validKey_normalizeKey (key : Bytes) : validKey (normalizeKey key) = validKey key := by
  have noComma : (0x2C ∈ normalizeKey key) ↔ (0x2C ∈ key) := by
    simp only [normalizeKey, List.mem_map]
    constructor
    · rintro ⟨b, mem, eq⟩
      rw [(lowerAscii_eq_comma b).mp eq] at mem
      exact mem
    · intro mem
      exact ⟨0x2C, mem, by decide⟩
  simp [validKey, normalizeKey_length, noComma]

/-- The path of a key's archive below its version directory. -/
def keyPath (key : Bytes) : Path :=
  keyNames (escape key)

/-- The key a path below a version directory stands for. -/
def decodeKey (path : Path) : Option Bytes :=
  (readNames path).bind unescape

/-- The most names a valid key's path has. -/
def maxNames : Nat := 8

/-- A key is recovered from its path. -/
theorem decodeKey_keyPath (key : Bytes) : decodeKey (keyPath key) = some key := by
  simp [decodeKey, keyPath, readNames_keyNames, unescape_escape]

/-- If one key's path is a prefix of another's, the keys are equal. -/
theorem keyPath_prefix {first second : Bytes} (starts : keyPath first <+: keyPath second) :
    first = second :=
  escape_injective (keyNames_prefix (fun mem => (escape_clean first _ mem).2.2.1 rfl)
    (fun mem => (escape_clean second _ mem).2.2.1 rfl) starts)

/-- Different keys have different paths. -/
theorem keyPath_injective {first second : Bytes} (same : keyPath first = keyPath second) :
    first = second :=
  keyPath_prefix (same ▸ List.prefix_refl _)

/-- A key's path is never empty. -/
theorem keyPath_ne_nil (key : Bytes) : keyPath key ≠ [] :=
  keyNames_ne_nil _

/-- Every name of a valid key's path is a valid entry name. -/
theorem keyPath_valid {key : Bytes} (valid : validKey key = true) :
    ∀ name ∈ keyPath key, validName name = true := by
  simp only [validKey, Bool.and_eq_true, decide_eq_true_eq] at valid
  have nonempty : key ≠ [] := fun empty => by simp [empty] at valid
  exact keyNames_valid (escape_ne_nil nonempty) fun c mem =>
    ⟨(escape_clean key c mem).1, (escape_clean key c mem).2.1, (escape_clean key c mem).2.2.1⟩

/-- A valid key's path has at most `maxNames` names. -/
theorem keyPath_length {key : Bytes} (valid : validKey key = true) :
    (keyPath key).length ≤ maxNames := by
  simp only [validKey, Bool.and_eq_true, decide_eq_true_eq] at valid
  have escaped := escape_length key
  have names := keyNames_length (escape key)
  simp only [keyPath, maxNames, pieceSize] at *
  omega

/-- Every name of a key's path is non-empty and holds no `/`, line feed, NUL,
or carriage return, so the path can be written cleanly on one line of a side file. -/
theorem keyPath_clean (key : Bytes) :
    ∀ name ∈ keyPath key, name ≠ [] ∧ 0x2F ∉ name ∧ 0x0A ∉ name ∧ 0x00 ∉ name ∧ 0x0D ∉ name := by
  have general : ∀ text : Bytes, (∀ c ∈ text, c ≠ 0x2F ∧ c ≠ 0x0A ∧ c ≠ 0x00 ∧ c ≠ 0x0D) →
      ∀ name ∈ keyNames text, name ≠ [] ∧ 0x2F ∉ name ∧ 0x0A ∉ name ∧ 0x00 ∉ name ∧ 0x0D ∉ name := by
    intro text
    fun_induction keyNames text with
    | case1 text small =>
      intro clean name mem
      simp only [List.mem_singleton] at mem
      subst mem
      refine ⟨by simp, ?_, ?_, ?_, ?_⟩
      · intro inName
        rcases List.mem_append.mp inName with inText | last
        · exact (clean _ inText).1 rfl
        · simp at last
      · intro inName
        rcases List.mem_append.mp inName with inText | last
        · exact (clean _ inText).2.1 rfl
        · simp at last
      · intro inName
        rcases List.mem_append.mp inName with inText | last
        · exact (clean _ inText).2.2.1 rfl
        · simp at last
      · intro inName
        rcases List.mem_append.mp inName with inText | last
        · exact (clean _ inText).2.2.2 rfl
        · simp at last
    | case2 text large ih =>
      intro clean name mem
      rcases List.mem_cons.mp mem with first | later
      · subst first
        refine ⟨?_, fun inName => (clean _ (List.mem_of_mem_take inName)).1 rfl,
          fun inName => (clean _ (List.mem_of_mem_take inName)).2.1 rfl,
          fun inName => (clean _ (List.mem_of_mem_take inName)).2.2.1 rfl,
          fun inName => (clean _ (List.mem_of_mem_take inName)).2.2.2 rfl⟩
        intro empty
        have len := congrArg List.length empty
        simp only [List.length_take, List.length_nil, pieceSize] at len large
        omega
      · exact ih (fun c inRest => clean c (List.mem_of_mem_drop inRest)) name later
  exact general (escape key) fun c mem =>
    ⟨(escape_clean key c mem).1, (escape_clean key c mem).2.2.2.1,
      (escape_clean key c mem).2.1, (escape_clean key c mem).2.2.2.2⟩

end Terrane.Cache.Actions
