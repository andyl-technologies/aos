import Terrane.Nix.StorePath

/-!
# The narinfo format

A narinfo is the text a Nix binary cache serves for one store path. It names
the path, the archive (NAR) that holds it, the archive's hash and size, the
store paths it refers to, and signatures.

```text
StorePath: /nix/store/7rjj86a15146cq1d3qy068lml7n7ykzm-hello-2.12.1
URL: nar/1b4sb93wp679q4zx9k1ignby1yna3z7c4c2ri3wphylbc2dwsys0.nar
Compression: none
FileHash: sha256:1b4sb93wp679q4zx9k1ignby1yna3z7c4c2ri3wphylbc2dwsys0
FileSize: 226552
NarHash: sha256:1b4sb93wp679q4zx9k1ignby1yna3z7c4c2ri3wphylbc2dwsys0
NarSize: 226552
References: 7rjj86a15146cq1d3qy068lml7n7ykzm-hello-2.12.1 q2bkrzvh4n9q0sd5iqkvibwldv0szkpp-glibc-2.40
Deriver: 3k1wymic8zsvjvmmm8c0ag7pjzw3vbdl-hello-2.12.1.drv
Sig: cache.example.org-1:c2lnbmF0dXJl...
CA: fixed:r:sha256:1b4sb93wp679q4zx9k1ignby1yna3z7c4c2ri3wphylbc2dwsys0
```

## Format

The text is a sequence of lines. Each line is a key, a colon, then either a
space and a value (`Key: value`) or an empty value right before the newline
(`Key:`), and a newline. A key holds no `:`; the key ends at the first one.
The last line ends with a newline like every other. `parse` accepts exactly
this, and `render` writes canonical `Key: value\n` lines (`parse_render`,
`parse_sound`). Keys this module does not name (`Deriver`, `Sig`, `CA`, and
any other) are kept and never interpreted.

## What the cache checks on upload

`check` applies these rules in order and reports the first that fails:

1. No key other than `Sig` appears twice.
2. `StorePath`, `URL`, `Compression`, `NarHash`, and `NarSize` are present.
3. `StorePath` is a valid store path in this cache's store directory.
4. `NarHash` is `sha256:` and the Nix base-32 of a 32-byte digest.
5. `NarSize` is a decimal number with no sign and no leading zero.
6. Each word of `References` (separated by spaces; absent means none) is a
   valid base name.

The result is the `Facts` the cache acts on. The cache does not verify
signatures; a client does, against its own trusted keys.

## What the cache serves

The cache stores the uploaded text unchanged and serves it with exactly
four lines rewritten (`serve`), because it serves the archive itself,
uncompressed, at a path of its own choosing:

```text
URL: nar/<the 52 characters of NarHash>.nar
Compression: none
FileHash: <the NarHash value>
FileSize: <the NarSize value>
```

Lines with these keys get these values; every other line is byte-identical
and in the same place, and no line is added or removed. A signature covers
the `fingerprint`: the store path, `NarHash`, `NarSize`, and the references.
None of those lines is rewritten, so every `Sig` line an uploader wrote
verifies against the served text exactly as it did against the uploaded one.

## Signatures

The cache keeps `Sig` lines and never verifies one. This is a decision, not
an omission. A client verifies each signature against its own trusted keys,
and a cache that verified would need a trust policy of its own: which keys,
for which paths, and what to do when they change. The cache guarantees one
thing: the served narinfo holds exactly the `Sig` lines of the stored one,
byte for byte and in order (`signatures_rewrite`).

A signature is added to a stored narinfo with `addSignature`, which appends
one `Sig` line and changes nothing else. The cache accepts a line whose key
name before the single `:` is non-empty printable non-whitespace ASCII
(`0x21..0x7E`) and whose body after `:` is non-empty base64 (`A-Z`, `a-z`,
`0-9`, `+`, `/`, `=`) (`validSignature`).

## Theorems

* `parse_sound`, `parse_render`: text and parsed lines correspond one to
  one.
* `rewriteLine_other`: a line with any other key is served unchanged.
* `signed_rewrite`, `check_rewrite`, `fingerprint_rewrite`: the signed
  fields, the cache's reading of them, and the signed bytes are the same
  for the served narinfo and the uploaded one.
* `parse_serve`, `read_serve`: the served text is a narinfo, with the same
  `Facts`.
* `serve_idempotent`: serving a served narinfo changes nothing.
* `read_valid`: the store path of an accepted narinfo is valid.
* `signatures_rewrite`: the served narinfo holds exactly the uploaded `Sig`
  lines, in order.
* `signed_addSignature`, `check_addSignature`, `read_addSignature`: adding a
  signature changes no signed field and not the cache's reading.
* `serve_addSignature`, `values_addSignature`: the new `Sig` line is the
  last line of the stored and the served text, and nothing else changes.
-/

namespace Terrane.Nix.Narinfo

open Ident (ascii)

/-! ## Lines -/

/-- One line: its key and its value. -/
abbrev Line := Bytes × Bytes

/-- The byte that ends a line. -/
def newline : UInt8 := 0x0A

/-- The byte that ends a key. -/
def colon : UInt8 := 0x3A

/-- The byte between the colon and the value. -/
def space : UInt8 := 0x20

/-- Reads up to the first newline: the line without it, and what follows.
Fails when there is no newline. -/
def takeLine : Bytes → Option (Bytes × Bytes)
  | [] => none
  | byte :: rest =>
    if byte = newline then some ([], rest)
    else
      match takeLine rest with
      | some (line, after) => some (byte :: line, after)
      | none => none

/-- Whether `b` is a valid narinfo field key byte: visible ASCII (`0x21..0x7E`)
excluding `:` (`0x3A`). Rejects control bytes (`< 0x21`, including NUL, `\r`,
`\n`, space, tab) and DEL (`0x7F`). -/
def validKeyByte (b : UInt8) : Bool :=
  0x21 ≤ b && b ≤ 0x7E && b ≠ colon

/-- Whether `b` is allowed inside a narinfo field value: rejects NUL (`0x00`),
CR (`0x0D`), and LF (`0x0A`). -/
def validValueByte (b : UInt8) : Bool :=
  b ≠ 0x00 && b ≠ 0x0D && b ≠ newline

/-- Every byte in `v` is allowed in a narinfo value (no NUL, CR, or LF). -/
def CleanValue (v : Bytes) : Prop :=
  ∀ b ∈ v, validValueByte b = true

/-- Helper that splits a line at its first colon, enforcing `validKeyByte` on
every key byte. Either a space and value follow (`Key: value`), or the line
ends immediately after the colon for an empty value (`Key:`). -/
def splitFieldRaw : Bytes → Option Line
  | [] => none
  | byte :: rest =>
    if byte = colon then
      match rest with
      | [] => some ([], [])
      | next :: value => if next = space then some ([], value) else none
    else if validKeyByte byte then
      match splitFieldRaw rest with
      | some (key, value) => some (byte :: key, value)
      | none => none
    else none

/-- Splits a line at its first colon. Rejects empty keys, control/whitespace or
non-ASCII bytes in keys (`< 0x21`, `≥ 0x7F`), and NUL/CR/LF bytes in values.
Either a space and value follow (`Key: value`), or the line ends immediately
after the colon for an empty value (`Key:`). -/
def splitField (line : Bytes) : Option Line :=
  match splitFieldRaw line with
  | some (key, value) =>
    if !key.isEmpty && value.all validValueByte then some (key, value)
    else none
  | none => none

/-- Reads every line of a text. `fuel` bounds the number of lines; `parse`
supplies enough. -/
def parseLines : Nat → Bytes → Option (List Line)
  | 0, text => if text = [] then some [] else none
  | fuel + 1, text =>
    if text = [] then some []
    else
      match takeLine text with
      | none => none
      | some (line, after) =>
        match splitField line, parseLines fuel after with
        | some field, some fields => some (field :: fields)
        | _, _ => none

/-- The text of lines. -/
def render : List Line → Bytes
  | [] => []
  | line :: rest => (line.1 ++ colon :: space :: line.2) ++ newline :: render rest

/-- A parsed narinfo: the text as uploaded and its lines in order. -/
structure _root_.Terrane.Nix.Narinfo where
  /-- The text, exactly as it was read. -/
  text : Bytes
  /-- The lines of the text. -/
  lines : List Line
  deriving DecidableEq

/-- Reads a narinfo. Fails on a line with no `: ` and on text that does not
end with a newline. -/
def parse (text : Bytes) : Option Narinfo :=
  match parseLines text.length text with
  | some lines => some ⟨text, lines⟩
  | none => none

/-- A line that `render` writes so that it reads back: non-empty key of visible
non-colon ASCII bytes (`validKeyByte`), and value holding no NUL, CR, or LF
(`CleanValue`). -/
def Clean (line : Line) : Prop :=
  line.1 ≠ [] ∧ (∀ b ∈ line.1, validKeyByte b = true) ∧ CleanValue line.2

/-- A valid key byte is neither colon nor newline. -/
theorem validKeyByte_ne {b : UInt8} (h : validKeyByte b = true) : b ≠ colon ∧ b ≠ newline := by
  simp only [validKeyByte, Bool.and_eq_true, decide_eq_true_eq] at h
  refine ⟨h.2, fun hNl => ?_⟩
  subst hNl
  have h1 := h.1.1
  revert h1
  decide

/-- A clean value holds no newline. -/
theorem CleanValue.noNewline {v : Bytes} (h : CleanValue v) : newline ∉ v := by
  intro hMem
  have hB := h newline hMem
  revert hB
  decide

/-- A line is read back up to its newline. -/
theorem takeLine_append {line : Bytes} (rest : Bytes) (clean : newline ∉ line) :
    takeLine (line ++ newline :: rest) = some (line, rest) := by
  induction line with
  | nil => simp [takeLine]
  | cons byte more ih =>
    have differ : byte ≠ newline := fun same => clean (same ▸ List.mem_cons_self)
    simp [takeLine, differ, ih fun listed => clean (List.mem_cons_of_mem _ listed)]

/-- Whatever `takeLine` reads was a line at the front. -/
theorem takeLine_sound {text line rest : Bytes} (taken : takeLine text = some (line, rest)) :
    text = line ++ newline :: rest ∧ newline ∉ line := by
  induction text generalizing line with
  | nil => simp [takeLine] at taken
  | cons byte more ih =>
    simp only [takeLine] at taken
    split at taken
    · next ends =>
      simp only [Option.some.injEq, Prod.mk.injEq] at taken
      simp [← taken.1, ← taken.2, ends]
    · next differ =>
      split at taken
      · next inner after found =>
        simp only [Option.some.injEq, Prod.mk.injEq] at taken
        obtain ⟨rfl, rfl⟩ := taken
        obtain ⟨whole, clean⟩ := ih found
        simp only [whole, List.cons_append, List.mem_cons, not_or, true_and]
        exact ⟨fun same => differ same.symm, clean⟩
      · simp at taken

private theorem splitFieldRaw_join {key : Bytes} (value : Bytes)
    (clean : ∀ b ∈ key, validKeyByte b = true) :
    splitFieldRaw (key ++ colon :: space :: value) = some (key, value) := by
  induction key with
  | nil => simp [splitFieldRaw]
  | cons byte more ih =>
    have hValid := clean byte List.mem_cons_self
    have differ : byte ≠ colon := (validKeyByte_ne hValid).1
    simp [splitFieldRaw, differ, hValid, ih fun b hb => clean b (List.mem_cons_of_mem _ hb)]

/-- A key and a value are read back from their line. -/
theorem splitField_join {key value : Bytes} (nonempty : key ≠ [])
    (cleanKey : ∀ b ∈ key, validKeyByte b = true) (cleanVal : CleanValue value) :
    splitField (key ++ colon :: space :: value) = some (key, value) := by
  have hNe : key.isEmpty = false := List.isEmpty_eq_false_iff.mpr nonempty
  have hVal : value.all validValueByte = true := List.all_eq_true.mpr cleanVal
  simp [splitField, splitFieldRaw_join value cleanKey, hNe, hVal]

private theorem splitFieldRaw_empty {key : Bytes} (clean : ∀ b ∈ key, validKeyByte b = true) :
    splitFieldRaw (key ++ [colon]) = some (key, []) := by
  induction key with
  | nil => simp [splitFieldRaw]
  | cons byte more ih =>
    have hValid := clean byte List.mem_cons_self
    have differ : byte ≠ colon := (validKeyByte_ne hValid).1
    simp [splitFieldRaw, differ, hValid, ih fun b hb => clean b (List.mem_cons_of_mem _ hb)]

/-- A key and an empty value without a trailing space (`Key:`) also read back. -/
theorem splitField_empty {key : Bytes} (nonempty : key ≠ [])
    (cleanKey : ∀ b ∈ key, validKeyByte b = true) :
    splitField (key ++ [colon]) = some (key, []) := by
  have hNe : key.isEmpty = false := List.isEmpty_eq_false_iff.mpr nonempty
  simp [splitField, splitFieldRaw_empty cleanKey, hNe]

private theorem splitFieldRaw_sound {line key value : Bytes}
    (split : splitFieldRaw line = some (key, value)) :
    (line = key ++ colon :: space :: value ∨ (value = [] ∧ line = key ++ [colon])) ∧
      ∀ b ∈ key, validKeyByte b = true := by
  induction line generalizing key with
  | nil => simp [splitFieldRaw] at split
  | cons byte more ih =>
    simp only [splitFieldRaw] at split
    split at split
    · next ends =>
      split at split
      · simp only [Option.some.injEq, Prod.mk.injEq] at split
        obtain ⟨rfl, rfl⟩ := split
        exact ⟨.inr ⟨rfl, by simp [ends]⟩, fun _ hm => nomatch hm⟩
      · next next rest =>
        split at split
        · next isSpace =>
          simp only [Option.some.injEq, Prod.mk.injEq] at split
          obtain ⟨rfl, rfl⟩ := split
          exact ⟨.inl (by simp [ends, isSpace]), fun _ hm => nomatch hm⟩
        · simp at split
    · split at split
      · next hValid =>
        split at split
        · next inner rest found =>
          simp only [Option.some.injEq, Prod.mk.injEq] at split
          obtain ⟨rfl, rfl⟩ := split
          obtain ⟨whole, clean⟩ := ih found
          refine ⟨?_, fun b hb => ?_⟩
          · rcases whole with spaced | ⟨empty, bare⟩
            · exact .inl (by simp [spaced])
            · exact .inr ⟨empty, by simp [bare]⟩
          · rcases List.mem_cons.mp hb with rfl | inInner
            · exact hValid
            · exact clean b inInner
        · simp at split
      · simp at split

/-- Whatever `splitField` reads was a non-empty valid key followed by `: ` and
a clean value, or a non-empty valid key followed by `:` with an empty value. -/
theorem splitField_sound {line key value : Bytes} (split : splitField line = some (key, value)) :
    (line = key ++ colon :: space :: value ∨ (value = [] ∧ line = key ++ [colon])) ∧
      Clean (key, value) := by
  unfold splitField at split
  cases hRaw : splitFieldRaw line with
  | none => simp [hRaw] at split
  | some pair =>
    rw [hRaw] at split
    simp only at split
    split at split
    · next hOk =>
      simp only [Option.some.injEq, Prod.mk.injEq] at split
      obtain ⟨rfl, rfl⟩ := split
      simp only [Bool.and_eq_true, Bool.not_eq_true', List.isEmpty_eq_false_iff,
        List.all_eq_true] at hOk
      obtain ⟨hShape, hKeyValid⟩ := splitFieldRaw_sound hRaw
      exact ⟨hShape, hOk.1, hKeyValid, hOk.2⟩
    · simp at split

/-- Clean lines are read back from their text, given fuel for each. -/
theorem parseLines_render {lines : List Line} (clean : ∀ line ∈ lines, Clean line) {fuel : Nat}
    (enough : lines.length ≤ fuel) : parseLines fuel (render lines) = some lines := by
  induction lines generalizing fuel with
  | nil => cases fuel <;> simp [parseLines, render]
  | cons line rest ih =>
    obtain ⟨keyNe, keyValid, valueClean⟩ := clean line List.mem_cons_self
    cases fuel with
    | zero => simp at enough
    | succ fuel =>
      have keyLine : newline ∉ line.1 := fun hMem => (validKeyByte_ne (keyValid newline hMem)).2 rfl
      have whole : newline ∉ line.1 ++ colon :: space :: line.2 := by
        simp only [List.mem_append, List.mem_cons, not_or]
        exact ⟨keyLine, by decide, by decide, valueClean.noNewline⟩
      have later := ih (fun other listed => clean other (List.mem_cons_of_mem _ listed))
        (Nat.le_of_succ_le_succ enough)
      rw [parseLines, render, takeLine_append _ whole]
      simp [splitField_join keyNe keyValid valueClean, later]

/-- Whatever `parseLines` reads has clean lines. -/
theorem parseLines_sound {fuel : Nat} {text : Bytes} {lines : List Line}
    (parsed : parseLines fuel text = some lines) : ∀ line ∈ lines, Clean line := by
  induction fuel generalizing text lines with
  | zero =>
    simp only [parseLines] at parsed
    split at parsed
    · simp only [Option.some.injEq] at parsed
      subst parsed
      intro _ mem
      cases mem
    · simp at parsed
  | succ fuel ih =>
    simp only [parseLines] at parsed
    split at parsed
    · simp only [Option.some.injEq] at parsed
      subst parsed
      intro _ mem
      cases mem
    · split at parsed
      · simp at parsed
      · next line after taken =>
        split at parsed
        · next field fields split later =>
          simp only [Option.some.injEq] at parsed
          obtain ⟨_, fieldClean⟩ := splitField_sound (key := field.1) (value := field.2) split
          have restClean := ih later
          subst parsed
          intro other listed
          rcases List.mem_cons.mp listed with same | inRest
          · exact same ▸ fieldClean
          · exact restClean other inRest
        · simp at parsed

/-- Extra fuel does not change what `parseLines` reads. -/
theorem parseLines_mono {fuel fuel' : Nat} {text : Bytes} {lines : List Line}
    (le : fuel ≤ fuel') (parsed : parseLines fuel text = some lines) :
    parseLines fuel' text = some lines := by
  induction fuel generalizing fuel' text lines with
  | zero =>
    simp only [parseLines] at parsed
    split at parsed
    · next empty =>
      simp only [Option.some.injEq] at parsed
      subst parsed empty
      cases fuel' <;> simp [parseLines]
    · simp at parsed
  | succ fuel ih =>
    cases fuel' with
    | zero => omega
    | succ fuel' =>
      simp only [parseLines] at parsed ⊢
      split at parsed
      · next empty => simp [empty] at parsed ⊢; exact parsed
      · next nonempty =>
        simp only [nonempty, ↓reduceIte]
        split at parsed
        · simp at parsed
        · next line after taken =>
          split at parsed
          · next field fields split later =>
            simp only [Option.some.injEq] at parsed
            simp [split, ih (Nat.le_of_succ_le_succ le) later, parsed]
          · simp at parsed

/-- Concatenating two parsed texts parses to their concatenated lines. -/
theorem parseLines_append {fuel₁ fuel₂ : Nat} {text₁ text₂ : Bytes} {lines₁ lines₂ : List Line}
    (p₁ : parseLines fuel₁ text₁ = some lines₁) (p₂ : parseLines fuel₂ text₂ = some lines₂) :
    parseLines (fuel₁ + fuel₂) (text₁ ++ text₂) = some (lines₁ ++ lines₂) := by
  induction fuel₁ generalizing text₁ lines₁ with
  | zero =>
    simp only [parseLines] at p₁
    split at p₁
    · next empty =>
      simp only [Option.some.injEq] at p₁
      subst p₁ empty
      simpa using p₂
    · simp at p₁
  | succ fuel₁ ih =>
    simp only [parseLines] at p₁
    split at p₁
    · next empty =>
      simp only [Option.some.injEq] at p₁
      subst p₁ empty
      simpa using parseLines_mono (Nat.le_add_left fuel₂ (fuel₁ + 1)) p₂
    · next nonempty =>
      split at p₁
      · simp at p₁
      · next line after taken =>
        split at p₁
        · next field fields split later =>
          simp only [Option.some.injEq] at p₁
          subst p₁
          obtain ⟨whole, lineClean⟩ := takeLine_sound taken
          have nonEmptyAppend : text₁ ++ text₂ ≠ [] := fun h =>
            nonempty (List.append_eq_nil_iff.mp h).1
          have takenAppend : takeLine (text₁ ++ text₂) = some (line, after ++ text₂) := by
            rw [whole, List.append_assoc, List.cons_append]
            exact takeLine_append (after ++ text₂) lineClean
          have step : fuel₁ + 1 + fuel₂ = (fuel₁ + fuel₂) + 1 := by omega
          rw [step, parseLines]
          simp only [nonEmptyAppend, ↓reduceIte, takenAppend, split, ih later, List.cons_append]
        · simp at p₁

/-- The text of lines is at least as long as their count. -/
theorem render_length (lines : List Line) : lines.length ≤ (render lines).length := by
  induction lines with
  | nil => simp
  | cons line rest ih =>
    simp only [render, List.length_append, List.length_cons]
    omega

/-- `parse` keeps the text, and every parsed line is clean. -/
theorem parse_sound {text : Bytes} {info : Narinfo} (parsed : parse text = some info) :
    info.text = text ∧ ∀ line ∈ info.lines, Clean line := by
  unfold parse at parsed
  split at parsed
  · next lines read =>
    simp only [Option.some.injEq] at parsed
    subst parsed
    exact ⟨rfl, parseLines_sound read⟩
  · simp at parsed

/-- Concatenating two parsed narinfos parses to their concatenated lines. -/
theorem parse_append {text₁ text₂ : Bytes} {info₁ info₂ : Narinfo}
    (p₁ : parse text₁ = some info₁) (p₂ : parse text₂ = some info₂) :
    parse (text₁ ++ text₂) = some ⟨text₁ ++ text₂, info₁.lines ++ info₂.lines⟩ := by
  unfold parse at p₁ p₂ ⊢
  split at p₁
  · next lines₁ read₁ =>
    split at p₂
    · next lines₂ read₂ =>
      simp only [Option.some.injEq] at p₁ p₂
      subst p₁ p₂
      simp only [List.length_append, parseLines_append read₁ read₂]
    · simp at p₂
  · simp at p₁

/-- Clean lines are read back from their text. -/
theorem parse_render {lines : List Line} (clean : ∀ line ∈ lines, Clean line) :
    parse (render lines) = some ⟨render lines, lines⟩ := by
  simp [parse, parseLines_render clean (render_length lines)]

/-! ## Fields -/

/-- The key `StorePath`: the full store path. -/
def keyStorePath : Bytes := ascii "StorePath"

/-- The key `URL`: where the archive file is, relative to the cache. -/
def keyUrl : Bytes := ascii "URL"

/-- The key `Compression`: how the archive file is compressed. -/
def keyCompression : Bytes := ascii "Compression"

/-- The key `FileHash`: the hash of the archive file as served. -/
def keyFileHash : Bytes := ascii "FileHash"

/-- The key `FileSize`: the size of the archive file as served. -/
def keyFileSize : Bytes := ascii "FileSize"

/-- The key `NarHash`: the hash of the uncompressed archive. -/
def keyNarHash : Bytes := ascii "NarHash"

/-- The key `NarSize`: the size of the uncompressed archive. -/
def keyNarSize : Bytes := ascii "NarSize"

/-- The key `References`: the base names of the store paths referred to. -/
def keyReferences : Bytes := ascii "References"

/-- The key `Sig`: one signature. The only key that may repeat. -/
def keySig : Bytes := ascii "Sig"

/-- The prefix of a `NarHash` value. -/
def hashPrefix : Bytes := ascii "sha256:"

/-- The value of the first line with a key. -/
def field (key : Bytes) : List Line → Option Bytes
  | [] => none
  | line :: rest => if line.1 = key then some line.2 else field key rest

/-- The values of every line with a key, in order. Used for `Sig`. -/
def values (key : Bytes) (lines : List Line) : List Bytes :=
  (lines.filter fun line => line.1 = key).map (·.2)

/-- The fields a signature covers, as written. -/
structure Signed where
  /-- The `StorePath` value. -/
  storePath : Option Bytes
  /-- The `NarHash` value. -/
  narHash : Option Bytes
  /-- The `NarSize` value. -/
  narSize : Option Bytes
  /-- The `References` value. -/
  references : Option Bytes
  deriving DecidableEq

/-- The signed fields of a narinfo's lines. -/
def signed (lines : List Line) : Signed :=
  ⟨field keyStorePath lines, field keyNarHash lines, field keyNarSize lines, field keyReferences lines⟩

/-- The value found under a key belongs to one of the lines. -/
theorem field_mem {key value : Bytes} {lines : List Line} (found : field key lines = some value) :
    (key, value) ∈ lines := by
  induction lines with
  | nil => simp [field] at found
  | cons line rest ih =>
    simp only [field] at found
    split at found
    · next same =>
      simp only [Option.some.injEq] at found
      exact List.mem_cons.mpr (.inl (Prod.ext same.symm found.symm))
    · exact List.mem_cons_of_mem _ (ih found)

/-! ## The upload check -/

/-- Why an uploaded narinfo is refused. -/
inductive Problem where
  /-- The text is not a sequence of `key: value` lines. -/
  | malformed
  /-- A key other than `Sig` appears twice. -/
  | repeated (key : Bytes)
  /-- A required key is absent. -/
  | missing (key : Bytes)
  /-- `StorePath` is not a valid store path in this cache's store
  directory. -/
  | storePath
  /-- `NarHash` is not `sha256:` and a base-32 SHA-256 digest. -/
  | narHash
  /-- `NarSize` is not a canonical decimal number. -/
  | narSize
  /-- A word of `References` is not a valid base name. -/
  | reference (word : Bytes)
  deriving DecidableEq, Repr

/-- What the cache acts on in an accepted narinfo. -/
structure Facts where
  /-- The store path. -/
  path : StorePath
  /-- The archive's SHA-256 digest in Nix base-32: 52 characters. -/
  narHash : Bytes
  /-- The archive's length in bytes. -/
  narSize : Nat
  /-- The store paths referred to, in the order written. -/
  references : List StorePath
  deriving DecidableEq

/-- The keys every narinfo must have. -/
def required : List Bytes :=
  [keyStorePath, keyUrl, keyCompression, keyNarHash, keyNarSize]

/-- The first key, other than `Sig`, that appears again later. -/
def repeated : List Bytes → Option Bytes
  | [] => none
  | key :: rest => if key ≠ keySig ∧ key ∈ rest then some key else repeated rest

/-- The number a decimal digit stands for. -/
def digit (c : UInt8) : Option Nat :=
  if 0x30 ≤ c ∧ c ≤ 0x39 then some (c.toNat - 0x30) else none

/-- Exclusive upper bound (`2^64`) on numeric fields (`NarSize`), matching
`Nar.limit` and preventing `u64` wrap-around in Rust implementations. -/
def sizeLimit : Nat := 256 ^ 8

/-- The number a canonical decimal text denotes: one or more digits, with no
leading zero unless the text is `0`, strictly below `sizeLimit` (`2^64`). -/
def number (text : Bytes) : Option Nat :=
  if text = [] ∨ (text.head? = some 0x30 ∧ text.length ≠ 1) then none
  else
    match text.foldlM (fun total c => (digit c).map (total * 10 + ·)) 0 with
    | some n => if n < sizeLimit then some n else none
    | none => none

/-- Every parsed `NarSize` is strictly below `sizeLimit` (`2^64`). -/
theorem number_bounded {text : Bytes} {n : Nat} (h : number text = some n) : n < sizeLimit := by
  unfold number at h
  split at h
  · cases h
  · cases hFold : text.foldlM (fun total c => (digit c).map (total * 10 + ·)) 0 with
    | none => simp [hFold] at h
    | some m =>
      rw [hFold] at h
      simp only at h
      split at h
      · next hLt => cases h; exact hLt
      · cases h

/-- The words of a value: the runs of bytes between spaces. `current` holds
the word being read, newest byte first. -/
def wordsFrom (current : Bytes) : Bytes → List Bytes
  | [] => if current = [] then [] else [current.reverse]
  | byte :: rest =>
    if byte = space then
      if current = [] then wordsFrom [] rest else current.reverse :: wordsFrom [] rest
    else wordsFrom (byte :: current) rest

/-- Reads base names, or reports the first that is not one. -/
def readReferences : List Bytes → Except Problem (List StorePath)
  | [] => .ok []
  | word :: rest =>
    match StorePath.parse word, readReferences rest with
    | none, _ => .error (.reference word)
    | some _, .error problem => .error problem
    | some path, .ok paths => .ok (path :: paths)

/-- The 52 base-32 characters of a `NarHash` value, when it is `sha256:` and
the text of a 32-byte digest. -/
def readNarHash (value : Bytes) : Option Bytes :=
  (stripPrefix hashPrefix value).bind fun text => (Base32.decode 32 text).map fun _ => text

/-- The upload check, as a function of the keys present and the signed
fields. It reads nothing else, which is why rewriting the four served lines
cannot change its answer. -/
def checkWith (storeDir : Bytes) (keys : List Bytes) (fields : Signed) : Except Problem Facts :=
  match repeated keys, required.find? (!keys.contains ·) with
  | some key, _ => .error (.repeated key)
  | none, some key => .error (.missing key)
  | none, none =>
    match fields.storePath.bind (StorePath.parseFull storeDir), fields.narHash.bind readNarHash,
      fields.narSize.bind number, readReferences (wordsFrom [] (fields.references.getD [])) with
    | none, _, _, _ => .error .storePath
    | some _, none, _, _ => .error .narHash
    | some _, some _, none, _ => .error .narSize
    | some _, some _, some _, .error problem => .error problem
    | some path, some narHash, some narSize, .ok references => .ok ⟨path, narHash, narSize, references⟩

/-- The upload check on a narinfo's lines: the facts the cache acts on, or
the first problem. -/
def check (storeDir : Bytes) (lines : List Line) : Except Problem Facts :=
  checkWith storeDir (lines.map (·.1)) (signed lines)

/-- Reads and checks an uploaded narinfo. -/
def read (storeDir : Bytes) (text : Bytes) : Except Problem (Narinfo × Facts) :=
  match parse text with
  | none => .error .malformed
  | some info =>
    match check storeDir info.lines with
    | .ok facts => .ok (info, facts)
    | .error problem => .error problem

/-- Bytes joined with commas. -/
def commaJoin : List Bytes → Bytes
  | [] => []
  | [only] => only
  | first :: rest => first ++ 0x2C :: commaJoin rest

/-- Inserts a byte string into a strictly ascending list, dropping duplicates. -/
def insertSorted (item : Bytes) : List Bytes → List Bytes
  | [] => [item]
  | head :: rest =>
    if item < head then item :: head :: rest
    else if item = head then head :: rest
    else head :: insertSorted item rest

/-- Sorts byte strings in ascending lexicographical order without duplicates,
matching stock Nix's `std::set<StorePath>` ordering in
`ValidPathInfo::fingerprint`. -/
def sortPaths : List Bytes → List Bytes
  | [] => []
  | head :: rest => insertSorted head (sortPaths rest)

/-- The bytes a signature covers:
`1;<store path>;<NarHash value>;<NarSize value>;<sorted full paths of the references, comma-separated>`.
Defined for an accepted narinfo. -/
def fingerprint (storeDir : Bytes) (lines : List Line) : Option Bytes :=
  match check storeDir lines with
  | .error _ => none
  | .ok facts =>
    some (ascii "1;" ++ facts.path.full storeDir ++ 0x3B :: (field keyNarHash lines).getD [] ++
      0x3B :: (field keyNarSize lines).getD [] ++
      0x3B :: commaJoin (sortPaths (facts.references.map (·.full storeDir))))

/-- The store path of an accepted narinfo is valid. -/
theorem check_valid {storeDir : Bytes} {lines : List Line} {facts : Facts}
    (accepted : check storeDir lines = .ok facts) : facts.path.valid = true := by
  unfold check checkWith at accepted
  split at accepted
  · simp at accepted
  · simp at accepted
  · split at accepted <;> try simp at accepted
    next path _ _ _ found _ _ _ =>
      obtain ⟨text, _, parsed⟩ := Option.bind_eq_some_iff.mp found
      rw [← accepted]
      exact (StorePath.full_of_parseFull parsed).2

/-! ## Serving -/

/-- The keys of the lines the cache rewrites. -/
def rewritten : List Bytes :=
  [keyUrl, keyCompression, keyFileHash, keyFileSize]

/-- One line as served, given the narinfo's `NarHash` and `NarSize`
values. -/
def rewriteLine (narHash narSize : Bytes) (line : Line) : Line :=
  if line.1 = keyUrl then (line.1, ascii "nar/" ++ (narHash.drop hashPrefix.length ++ ascii ".nar"))
  else if line.1 = keyCompression then (line.1, ascii "none")
  else if line.1 = keyFileHash then (line.1, narHash)
  else if line.1 = keyFileSize then (line.1, narSize)
  else line

/-- A narinfo's lines as served. -/
def rewrite (lines : List Line) : List Line :=
  lines.map (rewriteLine ((field keyNarHash lines).getD []) ((field keyNarSize lines).getD []))

/-- The text the cache serves for a stored narinfo. -/
def serve (info : Narinfo) : Bytes :=
  render (rewrite info.lines)

/-- Rewriting keeps a line's key. -/
theorem rewriteLine_key (narHash narSize : Bytes) (line : Line) :
    (rewriteLine narHash narSize line).1 = line.1 := by
  unfold rewriteLine
  repeat' split
  all_goals rfl

/-- A line whose key is not one of the four is served unchanged. -/
theorem rewriteLine_other (narHash narSize : Bytes) {line : Line} (other : line.1 ∉ rewritten) :
    rewriteLine narHash narSize line = line := by
  simp only [rewritten, List.mem_cons, List.not_mem_nil, or_false, not_or] at other
  simp [rewriteLine, other]

/-- Rewriting a rewritten line changes nothing. -/
theorem rewriteLine_twice (narHash narSize : Bytes) (line : Line) :
    rewriteLine narHash narSize (rewriteLine narHash narSize line) = rewriteLine narHash narSize line := by
  unfold rewriteLine
  repeat' split
  all_goals simp_all

/-- A field under any other key reads the same after rewriting. -/
theorem field_rewriteLine (narHash narSize : Bytes) {key : Bytes} (other : key ∉ rewritten)
    (lines : List Line) : field key (lines.map (rewriteLine narHash narSize)) = field key lines := by
  induction lines with
  | nil => rfl
  | cons line rest ih =>
    simp only [List.map, field, rewriteLine_key, ih]
    split
    · next same => rw [rewriteLine_other narHash narSize (same ▸ other)]
    · rfl

/-- Rewriting keeps the keys, in order. -/
theorem keys_rewrite (lines : List Line) : (rewrite lines).map (·.1) = lines.map (·.1) := by
  simp [rewrite, List.map_map, Function.comp_def, rewriteLine_key]

/-- The signed fields of the served narinfo are those of the uploaded
one. -/
theorem signed_rewrite (lines : List Line) : signed (rewrite lines) = signed lines := by
  simp [signed, rewrite, field_rewriteLine _ _ (by decide : keyStorePath ∉ rewritten),
    field_rewriteLine _ _ (by decide : keyNarHash ∉ rewritten),
    field_rewriteLine _ _ (by decide : keyNarSize ∉ rewritten),
    field_rewriteLine _ _ (by decide : keyReferences ∉ rewritten)]

/-- The cache reads the served narinfo exactly as it read the uploaded
one. -/
theorem check_rewrite (storeDir : Bytes) (lines : List Line) :
    check storeDir (rewrite lines) = check storeDir lines := by
  simp [check, keys_rewrite, signed_rewrite]

/-- The bytes a signature covers are the same for the served narinfo and
the uploaded one, so a signature valid for one is valid for the other. -/
theorem fingerprint_rewrite (storeDir : Bytes) (lines : List Line) :
    fingerprint storeDir (rewrite lines) = fingerprint storeDir lines := by
  have fields := signed_rewrite lines
  simp only [signed, Signed.mk.injEq] at fields
  simp [fingerprint, check_rewrite, fields.2.1, fields.2.2.1]

/-- Rewriting rewritten lines changes nothing. -/
theorem rewrite_rewrite (lines : List Line) : rewrite (rewrite lines) = rewrite lines := by
  have fields := signed_rewrite lines
  simp only [signed, Signed.mk.injEq] at fields
  rw [rewrite, fields.2.1, fields.2.2.1]
  simp [rewrite, List.map_map, Function.comp_def, rewriteLine_twice]

/-- Rewriting keeps lines clean. -/
theorem rewrite_clean {lines : List Line} (clean : ∀ line ∈ lines, Clean line) :
    ∀ line ∈ rewrite lines, Clean line := by
  have value : ∀ key, CleanValue ((field key lines).getD []) := by
    intro key
    cases found : field key lines with
    | none => intro _ hm; cases hm
    | some value => exact (clean _ (field_mem found)).2.2
  intro line listed
  obtain ⟨source, inLines, isLine⟩ := List.mem_map.mp listed
  obtain ⟨keyNe, keyValid, valueClean⟩ := clean source inLines
  have hash := value keyNarHash
  have size := value keyNarSize
  subst isLine
  refine ⟨by rwa [rewriteLine_key], by rwa [rewriteLine_key], ?_⟩
  unfold rewriteLine
  repeat' split
  · intro b hb
    rcases List.mem_append.mp hb with hNar | hRest
    · have hAll : (ascii "nar/").all validValueByte = true := by decide
      exact List.all_eq_true.mp hAll b hNar
    · rcases List.mem_append.mp hRest with hDrop | hExt
      · exact hash b (List.mem_of_mem_drop hDrop)
      · have hAll : (ascii ".nar").all validValueByte = true := by decide
        exact List.all_eq_true.mp hAll b hExt
  · intro b hb
    have hAll : (ascii "none").all validValueByte = true := by decide
    exact List.all_eq_true.mp hAll b hb
  · exact hash
  · exact size
  · exact valueClean

/-- The served text is a narinfo, and its lines are the rewritten lines. -/
theorem parse_serve {text : Bytes} {info : Narinfo} (parsed : parse text = some info) :
    parse (serve info) = some ⟨serve info, rewrite info.lines⟩ :=
  parse_render (rewrite_clean (parse_sound parsed).2)

/-- The cache accepts what it serves, with the same facts: a served narinfo
can be uploaded to another cache with the same store directory. -/
theorem read_serve {storeDir text : Bytes} {info : Narinfo} {facts : Facts}
    (accepted : read storeDir text = .ok (info, facts)) :
    read storeDir (serve info) = .ok (⟨serve info, rewrite info.lines⟩, facts) := by
  unfold read at accepted
  split at accepted
  · simp at accepted
  · next found parsed =>
    split at accepted
    · next checked =>
      simp only [Except.ok.injEq, Prod.mk.injEq] at accepted
      obtain ⟨same, sameFacts⟩ := accepted
      subst same sameFacts
      simp [read, parse_serve parsed, check_rewrite, checked]
    · simp at accepted

/-- Serving is idempotent: what the cache serves for a served narinfo is
that narinfo. -/
theorem serve_idempotent (info : Narinfo) :
    serve ⟨serve info, rewrite info.lines⟩ = serve info := by
  simp [serve, rewrite_rewrite]

/-- What `read` accepts parsed from the text given, and its store path is
valid. -/
theorem read_valid {storeDir text : Bytes} {info : Narinfo} {facts : Facts}
    (accepted : read storeDir text = .ok (info, facts)) :
    parse text = some info ∧ facts.path.valid = true := by
  unfold read at accepted
  split at accepted
  · simp at accepted
  · next found parsed =>
    split at accepted
    · next checked =>
      simp only [Except.ok.injEq, Prod.mk.injEq] at accepted
      exact ⟨accepted.1 ▸ parsed, accepted.2 ▸ check_valid checked⟩
    · simp at accepted

/-! ## Signatures -/

/-- The text of joined lines is the joined text. -/
theorem render_append (first second : List Line) : render (first ++ second) = render first ++ render second := by
  induction first with
  | nil => rfl
  | cons line rest ih => simp [render, ih]

/-- A line appended under another key does not change a field. -/
theorem field_append {key : Bytes} (lines : List Line) {line : Line} (other : line.1 ≠ key) :
    field key (lines ++ [line]) = field key lines := by
  induction lines with
  | nil => simp [field, other]
  | cons head rest ih => simp [field, ih]

/-- The values under any key the cache does not rewrite are served
unchanged and in order. -/
theorem values_rewrite {key : Bytes} (other : key ∉ rewritten) (lines : List Line) :
    values key (rewrite lines) = values key lines := by
  unfold rewrite
  generalize (field keyNarHash lines).getD [] = narHash
  generalize (field keyNarSize lines).getD [] = narSize
  induction lines with
  | nil => rfl
  | cons line rest ih =>
    simp only [values] at ih ⊢
    simp only [List.map_cons, List.filter_cons, rewriteLine_key]
    split
    · next same =>
      have isKey : line.1 = key := by simpa using same
      simp [rewriteLine_other narHash narSize (isKey ▸ other), ih]
    · exact ih

/-- The served narinfo holds exactly the `Sig` lines of the uploaded one, in
the same order. This is everything the cache guarantees about signatures:
it keeps them and never verifies one. -/
theorem signatures_rewrite (lines : List Line) : values keySig (rewrite lines) = values keySig lines :=
  values_rewrite (by decide) lines

/-- Decodes a single RFC 4648 base64 data character (`A-Z`, `a-z`, `0-9`, `+`, `/`)
to its 6-bit value (`0..63`), or `none` for any other byte. -/
def base64DataValue (b : UInt8) : Option Nat :=
  if 0x41 ≤ b && b ≤ 0x5A then some (b.toNat - 0x41)
  else if 0x61 ≤ b && b ≤ 0x7A then some (b.toNat - 0x61 + 26)
  else if 0x30 ≤ b && b ≤ 0x39 then some (b.toNat - 0x30 + 52)
  else if b == 0x2B then some 62
  else if b == 0x2F then some 63
  else none

/-- Whether `b` is a valid non-padding base64 data character (`A-Z`, `a-z`, `0-9`, `+`, `/`). -/
def validBase64DataByte (b : UInt8) : Bool :=
  (base64DataValue b).isSome

/-- Whether `b` is a valid base64 character (`A-Z`, `a-z`, `0-9`, `+`, `/`, `=`). -/
def validBase64Byte (b : UInt8) : Bool :=
  validBase64DataByte b || b == 0x3D

/-- Whether the final data byte before `padLen` padding `=` characters has
canonical zero trailing bits per RFC 4648 §3.5:
* `padLen = 0`: no trailing-bit constraint;
* `padLen = 1` (`=`): low 2 bits must be zero (`val % 4 == 0`, i.e.,
  `[A, E, I, M, Q, U, Y, c, g, k, o, s, w, 0, 4, 8]`);
* `padLen = 2` (`==`): low 4 bits must be zero (`val % 16 == 0`, i.e.,
  `[A, Q, g, w]`). -/
def validBase64PaddingBits (data : Bytes) (padLen : Nat) : Bool :=
  match padLen with
  | 0 => true
  | 1 => (data.getLast?.bind base64DataValue).any (· % 4 == 0)
  | 2 => (data.getLast?.bind base64DataValue).any (· % 16 == 0)
  | _ => false

/-- Whether `bytes` is a non-empty canonical RFC 4648 §3.5 base64 string:
length is a positive multiple of 4 (`≥ 4`, `length % 4 == 0`), all data
characters before `=` are in `[A-Za-z0-9+/]`, at least one data character is
present, at most 2 `=` padding characters appear strictly at the end (no `=`
before non-`=`, and not all `=`), and any unused trailing bits before `=` or
`==` are zero. -/
def validBase64 (bytes : Bytes) : Bool :=
  bytes.length ≥ 4 && bytes.length % 4 == 0 &&
    match bytes.span (· != 0x3D) with
    | (data, pad) =>
      !data.isEmpty && data.all validBase64DataByte &&
        pad.length ≤ 2 && pad.all (· == 0x3D) &&
        validBase64PaddingBits data pad.length

/-- Non-canonical trailing bits before `==` (`"AB=="`, low 4 bits = 1) are rejected. -/
theorem validBase64_rejects_noncanonical_pad2 :
    validBase64 [0x41, 0x42, 0x3D, 0x3D] = false := by decide

/-- Non-canonical trailing bits before `=` (`"ABC="`, low 2 bits = 2) are rejected. -/
theorem validBase64_rejects_noncanonical_pad1 :
    validBase64 [0x41, 0x42, 0x43, 0x3D] = false := by decide

/-- Canonical padding (`"AQ=="` and `"ABE="`) is accepted. -/
theorem validBase64_accepts_canonical_padding :
    validBase64 [0x41, 0x51, 0x3D, 0x3D] = true ∧
      validBase64 [0x41, 0x42, 0x45, 0x3D] = true := by decide

/-- Whether `b` is allowed in a `Sig` key name: printable non-whitespace ASCII
(`0x21..0x7E`), rejecting spaces, control bytes (`< 0x21`), and DEL (`0x7F`). -/
def validSigByte (b : UInt8) : Bool :=
  0x21 ≤ b && b ≤ 0x7E

/-- Whether a signature may be added: holds a non-empty key name of printable
non-whitespace ASCII (`0x21..0x7E`) before the single `:`, followed by a
structurally valid RFC 4648 base64 body (`validBase64`). Rejects multiple
colons (`foo::`, `a:b:c`), spaces, control bytes, non-base64 bytes, invalid
lengths, all-padding (`====`), and misplaced `=` (`a=b`, `aa=b`). The cache
checks this much so the narinfo stays well formed; it does not verify the
cryptographic signature. -/
def validSignature (signature : Bytes) : Bool :=
  signature.all validSigByte &&
    match signature.span (· != colon) with
    | (keyName, _ :: sigBody) =>
      !keyName.isEmpty && validBase64 sigBody
    | _ => false

/-- A signature that may be added is a clean narinfo value (holds no NUL, CR,
or LF). -/
theorem validSignature_oneLine {signature : Bytes} (valid : validSignature signature = true) :
    CleanValue signature := by
  simp only [validSignature, Bool.and_eq_true, List.all_eq_true] at valid
  intro b hb
  have hSig := valid.1 b hb
  simp only [validSigByte, Bool.and_eq_true, decide_eq_true_eq] at hSig
  have h1 := hSig.1
  have h2 := hSig.2
  simp only [validValueByte, Bool.and_eq_true, decide_eq_true_eq]
  refine ⟨⟨?_, ?_⟩, ?_⟩
  · intro hEq; subst hEq; revert h1; decide
  · intro hEq; subst hEq; revert h1; decide
  · intro hEq; subst hEq; revert h1; decide

/-- A narinfo with one more `Sig` line, appended as its last line. Every
other byte of the text is kept. -/
def addSignature (info : Narinfo) (signature : Bytes) : Narinfo :=
  ⟨info.text ++ render [(keySig, signature)], info.lines ++ [(keySig, signature)]⟩

/-- One more `Sig` key repeats nothing. -/
theorem repeated_sig (keys : List Bytes) : repeated (keys ++ [keySig]) = repeated keys := by
  induction keys with
  | nil => simp [repeated]
  | cons key rest ih =>
    by_cases isSig : key = keySig <;> simp [repeated, ih, isSig]

/-- Adding a signature changes no signed field. -/
theorem signed_addSignature (lines : List Line) (signature : Bytes) :
    signed (lines ++ [(keySig, signature)]) = signed lines := by
  simp [signed, field_append lines (line := (keySig, signature)) (by decide : keySig ≠ keyStorePath),
    field_append lines (line := (keySig, signature)) (by decide : keySig ≠ keyNarHash),
    field_append lines (line := (keySig, signature)) (by decide : keySig ≠ keyNarSize),
    field_append lines (line := (keySig, signature)) (by decide : keySig ≠ keyReferences)]

/-- Adding a signature does not change how the cache reads a narinfo. -/
theorem check_addSignature (storeDir : Bytes) (lines : List Line) (signature : Bytes) :
    check storeDir (lines ++ [(keySig, signature)]) = check storeDir lines := by
  have found : required.find? (fun key => !(lines.map (·.1) ++ [keySig]).contains key) =
      required.find? (fun key => !(lines.map (·.1)).contains key) := by
    have listed : ∀ key, key ≠ keySig →
        (key ∈ lines.map (·.1) ++ [keySig] ↔ key ∈ lines.map (·.1)) := by
      intro key differ
      simp [differ]
    simp only [required, List.find?_cons, List.find?_nil, List.contains_eq_mem, listed keyStorePath (by decide),
      listed keyUrl (by decide), listed keyCompression (by decide), listed keyNarHash (by decide),
      listed keyNarSize (by decide)]
  simp only [check, checkWith, List.map_append, List.map_cons, List.map_nil, signed_addSignature,
    repeated_sig, found]

/-- The lines served after a signature is added are the lines served
before, then the new `Sig` line. -/
theorem rewrite_addSignature (lines : List Line) (signature : Bytes) :
    rewrite (lines ++ [(keySig, signature)]) = rewrite lines ++ [(keySig, signature)] := by
  have fields := signed_addSignature lines signature
  simp only [signed, Signed.mk.injEq] at fields
  rw [rewrite, fields.2.1, fields.2.2.1, List.map_append]
  simp [rewrite, rewriteLine_other _ _ (line := (keySig, signature)) (show keySig ∉ rewritten by decide)]

/-- The text served after a signature is added is the text served before
with the `Sig` line appended. -/
theorem serve_addSignature (info : Narinfo) (signature : Bytes) :
    serve (addSignature info signature) = serve info ++ render [(keySig, signature)] := by
  simp only [serve, addSignature, rewrite_addSignature, render_append]

/-- The signatures after one is added are those before, then the new one. -/
theorem values_addSignature (info : Narinfo) (signature : Bytes) :
    values keySig (addSignature info signature).lines = values keySig info.lines ++ [signature] := by
  simp [values, addSignature]

/-- A narinfo with a signature added reads back as itself, with the same
facts. -/
theorem read_addSignature {storeDir text signature : Bytes} {info : Narinfo} {facts : Facts}
    (accepted : read storeDir text = .ok (info, facts)) (oneLine : CleanValue signature) :
    read storeDir (addSignature info signature).text = .ok (addSignature info signature, facts) := by
  unfold read at accepted
  split at accepted
  · simp at accepted
  · next found parsed =>
    split at accepted
    · next checked =>
      simp only [Except.ok.injEq, Prod.mk.injEq] at accepted
      obtain ⟨same, sameFacts⟩ := accepted
      subst same sameFacts
      obtain ⟨kept, _⟩ := parse_sound parsed
      have sigClean : ∀ line ∈ [(keySig, signature)], Clean line := by
        intro line listed
        rw [List.mem_singleton.mp listed]
        exact ⟨show keySig ≠ [] by decide,
          fun b hb => List.all_eq_true.mp (show keySig.all validKeyByte = true by decide) b hb,
          oneLine⟩
      have sigParsed := parse_render sigClean
      have joined := parse_append parsed sigParsed
      rw [← kept] at joined
      simp only [read, addSignature, joined, check_addSignature, checked]
    · simp at accepted

end Terrane.Nix.Narinfo
