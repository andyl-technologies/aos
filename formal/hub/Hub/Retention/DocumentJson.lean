import Hub.Retention.Document

/-!
# The canonical JSON text of a selector document

The selector digest is SHA-256 of one exact text: the canonical selector
document rendered as JSON. This module is that rendering, so the bytes a
subscription stores and hashes are specified, not left to a serializer's
defaults.

## Design

* **Member names are the lower-camel-case names of the wire message**:
  `allReleases`, `channelTargets` (`all`, `names`), `currentCatalog`,
  `recentReleases` (`count`, `includePrereleases`), `releaseTags`, and
  `semver` (`includePrereleases`, `requirement`).
* **Members appear in byte order of their names**, at both levels, with no
  whitespace.
* **A member with its default value is omitted**: a false flag, an absent
  term, an empty list, an empty string, and a zero count. A selector with
  no term renders as `{}`; a present term whose members are all default
  renders as `{}` inside.
* **Strings are escaped minimally** (`escapeChar`): `"` and `\` with a
  backslash; backspace, tab, line feed, form feed, and carriage return by
  their short escapes; every other character below U+0020 as `\u00` and two
  lower-case hexadecimal digits; everything else unchanged. The text is
  encoded as UTF-8 before hashing.
* **Numbers are decimal without leading zeros.**

The rendering is applied to the canonical form of a selector
(`canonicalText`), so tags and channel names are already sorted and
deduplicated and the requirement is in canonical spelling.

## What is proved

The parts of the document a caller chooses freely are strings: exact tags,
channel names, and the requirement. Their rendering is proved
self-delimiting here (`quoted_prefix_free`, `elems_prefix_free`): no choice
of characters in one string can make a rendered string, or a rendered list
of strings, read as a different string or list followed by other text.

`Hub.Retention.DocumentInjective` builds on these two lemmas and proves the
whole rendering injective: two documents with the same text are the same
document, member for member, including which members are omitted and the
decimal count. Nothing about the rendering is assumed.

## Theorems

* `hexValue_hexChar`, `readChar_escapeChar`: an escaped character reads
  back as the character.
* `escapeChar_prefix_free`: the escapes of two characters, each followed by
  any text, are equal only for the same character and the same text.
* `escapeChar_not_quote`: no escape begins with a bare quote.
* `body_prefix_free`, `quoted_prefix_free`: a rendered string followed by
  any text determines the string and the text.
* `elems_prefix_free`, `array_injective`: a rendered list of strings
  followed by any text determines the list and the text.
* `render_examples`: the exact text of representative documents.
-/

namespace Hub.Retention.Selector

/-! ## Strings -/

/-- A lower-case hexadecimal digit character. -/
def hexChar (digit : Nat) : Nat :=
  if digit < 10 then 48 + digit else 87 + digit

/-- The JSON escape of one character. -/
def escapeChar (c : Nat) : Text :=
  if c = 34 then [92, 34]
  else if c = 92 then [92, 92]
  else if c = 8 then [92, 98]
  else if c = 9 then [92, 116]
  else if c = 10 then [92, 110]
  else if c = 12 then [92, 102]
  else if c = 13 then [92, 114]
  else if c < 32 then [92, 117, 48, 48, hexChar (c / 16), hexChar (c % 16)]
  else [c]

/-- The escaped characters of a string and its closing quote. -/
def body : Text → Text
  | [] => [34]
  | c :: rest => escapeChar c ++ body rest

/-- A JSON string. -/
def quoted (value : Text) : Text :=
  34 :: body value

/-- The value of a lower-case hexadecimal digit character. -/
def hexValue (c : Nat) : Nat :=
  if c < 58 then c - 48 else c - 87

/-- Reads the part of an escape after its backslash: the character and the
remaining text. -/
def readEscape : Text → Option (Nat × Text)
  | [] => none
  | kind :: rest =>
    if kind = 34 then some (34, rest)
    else if kind = 92 then some (92, rest)
    else if kind = 98 then some (8, rest)
    else if kind = 116 then some (9, rest)
    else if kind = 110 then some (10, rest)
    else if kind = 102 then some (12, rest)
    else if kind = 114 then some (13, rest)
    else if kind = 117 then
      match rest with
      | _ :: _ :: high :: low :: tail => some (hexValue high * 16 + hexValue low, tail)
      | _ => none
    else none

/-- Reads one possibly escaped character: the character and the remaining
text. -/
def readChar : Text → Option (Nat × Text)
  | [] => none
  | c :: rest => if c = 92 then readEscape rest else some (c, rest)

/-- A hexadecimal digit character reads back as its digit. -/
theorem hexValue_hexChar {digit : Nat} (small : digit < 16) : hexValue (hexChar digit) = digit := by
  unfold hexChar hexValue
  split <;> split <;> omega

/-- Reading an escaped character followed by any text returns the character
and the text. -/
theorem readChar_escapeChar (c : Nat) (rest : Text) :
    readChar (escapeChar c ++ rest) = some (c, rest) := by
  unfold escapeChar
  repeat' split
  · rename_i h; simp [readChar, readEscape, h]
  · rename_i h; simp [readChar, readEscape, h]
  · rename_i h; simp [readChar, readEscape, h]
  · rename_i h; simp [readChar, readEscape, h]
  · rename_i h; simp [readChar, readEscape, h]
  · rename_i h; simp [readChar, readEscape, h]
  · rename_i h; simp [readChar, readEscape, h]
  · rename_i control
    have high : c / 16 < 16 := by omega
    have low : c % 16 < 16 := by omega
    simp only [List.cons_append, List.nil_append, readChar, ↓reduceIte, readEscape,
      Nat.reduceEqDiff, hexValue_hexChar high, hexValue_hexChar low, Option.some.injEq,
      Prod.mk.injEq, and_true]
    omega
  · rename_i notQuote notBackslash _ _ _ _ _ _
    simp [readChar, notBackslash]

/-- The escapes of two characters, each followed by any text, agree only for
the same character followed by the same text. -/
theorem escapeChar_prefix_free {c d : Nat} {r1 r2 : Text}
    (same : escapeChar c ++ r1 = escapeChar d ++ r2) : c = d ∧ r1 = r2 := by
  have read := readChar_escapeChar c r1
  rw [same, readChar_escapeChar d r2] at read
  simp only [Option.some.injEq, Prod.mk.injEq] at read
  exact ⟨read.1.symm, read.2.symm⟩

/-- No escape begins with a bare quote. -/
theorem escapeChar_not_quote (c : Nat) (rest tail : Text) : escapeChar c ++ rest ≠ 34 :: tail := by
  unfold escapeChar
  repeat' split
  all_goals simp
  all_goals omega

/-- An escaped string body followed by any text determines the string and
the text. -/
theorem body_prefix_free : ∀ {a b : Text} {r1 r2 : Text}, body a ++ r1 = body b ++ r2 →
    a = b ∧ r1 = r2
  | [], [], _, _, same => by simpa [body] using same
  | [], d :: rest, r1, r2, same => by
    simp only [body, List.cons_append, List.nil_append, List.append_assoc] at same
    exact absurd same.symm (escapeChar_not_quote d _ _)
  | c :: rest, [], r1, r2, same => by
    simp only [body, List.cons_append, List.nil_append, List.append_assoc] at same
    exact absurd same (escapeChar_not_quote c _ _)
  | c :: rest, d :: others, r1, r2, same => by
    simp only [body, List.append_assoc] at same
    obtain ⟨head, tail⟩ := escapeChar_prefix_free same
    obtain ⟨equal, remainder⟩ := body_prefix_free tail
    exact ⟨by rw [head, equal], remainder⟩

/-- A JSON string followed by any text determines the string and the text:
the contents of one string can never be read as a different string followed
by other text. -/
theorem quoted_prefix_free {a b : Text} {r1 r2 : Text} (same : quoted a ++ r1 = quoted b ++ r2) :
    a = b ∧ r1 = r2 := by
  simp only [quoted, List.cons_append, List.cons.injEq, true_and] at same
  exact body_prefix_free same

/-! ## Lists of strings -/

/-- The elements of a JSON array of strings and its closing bracket. -/
def elems : List Text → Text
  | [] => [93]
  | [value] => quoted value ++ [93]
  | value :: next :: rest => quoted value ++ 44 :: elems (next :: rest)

/-- A JSON array of strings. -/
def array (values : List Text) : Text :=
  91 :: elems values

/-- The rendered elements of a list followed by any text determine the list
and the text. -/
theorem elems_prefix_free : ∀ {a b : List Text} {r1 r2 : Text}, elems a ++ r1 = elems b ++ r2 →
    a = b ∧ r1 = r2
  | [], [], _, _, same => by simpa [elems] using same
  | [], [v], _, _, same => by simp [elems, quoted] at same
  | [], v :: w :: rest, _, _, same => by simp [elems, quoted] at same
  | [u], [], _, _, same => by simp [elems, quoted] at same
  | u :: x :: rest, [], _, _, same => by simp [elems, quoted] at same
  | [u], [v], r1, r2, same => by
    simp only [elems, List.append_assoc] at same
    obtain ⟨equal, tail⟩ := quoted_prefix_free same
    simp only [List.cons_append, List.nil_append, List.cons.injEq, true_and] at tail
    exact ⟨by rw [equal], tail⟩
  | [u], v :: w :: rest, r1, r2, same => by
    simp only [elems, List.append_assoc] at same
    obtain ⟨_, tail⟩ := quoted_prefix_free same
    simp at tail
  | u :: x :: rest, [v], r1, r2, same => by
    simp only [elems, List.append_assoc] at same
    obtain ⟨_, tail⟩ := quoted_prefix_free same
    simp at tail
  | u :: x :: rest, v :: w :: others, r1, r2, same => by
    simp only [elems, List.append_assoc] at same
    obtain ⟨equal, tail⟩ := quoted_prefix_free same
    simp only [List.cons_append, List.cons.injEq, true_and] at tail
    obtain ⟨lists, remainder⟩ := elems_prefix_free tail
    exact ⟨by rw [equal, lists], remainder⟩

/-- Two lists of strings with the same JSON array are the same list. -/
theorem array_injective {a b : List Text} (same : array a = array b) : a = b := by
  simp only [array, List.cons.injEq, true_and] at same
  have padded : elems a ++ [] = elems b ++ [] := by simpa using same
  exact (elems_prefix_free padded).1

/-! ## The document -/

/-- A decimal number. -/
def number (n : Nat) : Text :=
  (Nat.toDigits 10 n).map Char.toNat

/-- A member: its quoted name, a colon, and its value. -/
def member (name : String) (value : Text) : Text :=
  quoted (text name) ++ 58 :: value

/-- A JSON object from its present members. -/
def object (members : List Text) : Text :=
  123 :: join [44] members ++ [125]

/-- The literal `true`. -/
def trueText : Text :=
  text "true"

/-- The JSON text of a document; members with default values are omitted. -/
def renderSpec (spec : Spec) : Text :=
  object
    ((if spec.allReleases then [member "allReleases" trueText] else [])
      ++ (match spec.channelTargets with
        | some .all => [member "channelTargets" (object [member "all" trueText])]
        | some (.names names) =>
          [member "channelTargets"
            (object (if names.isEmpty then [] else [member "names" (array names)]))]
        | none => [])
      ++ (if spec.currentCatalog then [member "currentCatalog" trueText] else [])
      ++ (match spec.recentReleases with
        | some (count, pre) =>
          [member "recentReleases" (object
            ((if count = 0 then [] else [member "count" (number count)])
              ++ (if pre then [member "includePrereleases" trueText] else [])))]
        | none => [])
      ++ (if spec.releaseTags.isEmpty then [] else [member "releaseTags" (array spec.releaseTags)])
      ++ (match spec.semver with
        | some (requirement, pre) =>
          [member "semver" (object
            ((if pre then [member "includePrereleases" trueText] else [])
              ++ (if (Requirement.render requirement).isEmpty then []
                else [member "requirement" (quoted (Requirement.render requirement))])))]
        | none => []))

/-- The text the selector digest is computed over: the JSON text of the
canonical form. -/
def canonicalText (spec : Spec) : Text :=
  renderSpec (canonicalize spec)

/-- The exact text of representative documents: an empty selector; flags
and a recent-release term; sorted, deduplicated tags; a tag with a quote and
a control character; and named channels. -/
theorem render_examples :
    canonicalText ⟨false, none, none, [], none, false⟩ = text "{}" ∧
      canonicalText ⟨true, none, some (3, false), [], none, true⟩
        = text "{\"allReleases\":true,\"currentCatalog\":true,\"recentReleases\":{\"count\":3}}" ∧
      canonicalText ⟨false, none, none, [text "v2", text "v1", text "v2"], none, false⟩
        = text "{\"releaseTags\":[\"v1\",\"v2\"]}" ∧
      canonicalText ⟨false, none, none, [[97, 34, 1]], none, false⟩
        = text "{\"releaseTags\":[\"a\\\"\\u0001\"]}" ∧
      canonicalText ⟨false, some (.names [text "stable", text "beta"]), none, [], none, false⟩
        = text "{\"channelTargets\":{\"names\":[\"beta\",\"stable\"]}}" ∧
      canonicalText ⟨false, some .all, some (100, true), [], none, false⟩
        = text ("{\"channelTargets\":{\"all\":true}," ++
            "\"recentReleases\":{\"count\":100,\"includePrereleases\":true}}") := by
  decide

end Hub.Retention.Selector
