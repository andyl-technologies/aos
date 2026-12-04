import Hub.Retention.Order
import Hub.Retention.Text

/-!
# SemVer 2.0.0 versions and precedence

Retention selectors reason about release tags as SemVer 2.0.0 versions. This
module is the exact definition both runtimes implement: which tag texts are
versions, how a version is spelled canonically, and which of two versions is
newer.

## Design

* **Numeric identifiers are unbounded.** SemVer sets no integer size, so the
  three core numbers and every numeric prerelease identifier are kept as
  their decimal digits and never narrowed to a machine integer. Two numeric
  identifiers compare by digit count and then digit by digit
  (`cmpDecimal`). Because leading zeros are rejected, that is numeric
  comparison at any size (`cmpDecimal_value`), so a 20-digit identifier
  orders correctly against a 21-digit one.
* **Accepted text is already canonical.** `parse` rejects leading zeros,
  empty identifiers, partial versions, and any character outside the SemVer
  alphabet, so the only text that parses to a version is that version's
  canonical spelling (`parse_render`). An implementation can therefore use
  the accepted tag text as the canonical spelling without re-rendering.
* **Build metadata is validated and then ignored.** `parseTag` accepts a
  release tag with `+build` metadata, checks the metadata's syntax, and
  returns the version without it. Two tags that differ only in build
  metadata are the same version. `parse` itself rejects `+`, which is what a
  retention requirement needs: a requirement names versions, never builds.
* **Precedence follows SemVer section 11.** Compare major, minor, and patch
  numerically; a version without a prerelease is newer than the same core
  with one; prereleases compare identifier by identifier, numeric below
  alphanumeric, numeric by value, alphanumeric by bytes, and a prerelease
  that is a proper prefix of another is older.

## What an implementer must do

Parse with exactly this grammar (no `v` prefix, no whitespace, no partial
versions), compare numeric identifiers without converting them to a fixed
width integer, and treat `precedence` returning `.eq` as "the same version".

## Theorems

* `parse_render`: text that parses is the canonical spelling of its version.
* `render_parse`: the canonical spelling of a well-formed version parses
  back to it.
* `parse_wf`: every parsed version is well formed.
* `render_injective`: well-formed versions with the same spelling are equal.
* `parseTag_plain`, `parseTag_build`: a tag without build metadata parses as
  a version; valid build metadata is dropped.
* `precedence_strict`: precedence is a strict total order on versions.
* `precedence_refl`, `precedence_total`, `precedence_trans`,
  `precedence_antisymm`: its reflexivity, totality, transitivity, and
  antisymmetry stated separately.
* `release_above_prerelease`: a release is newer than each of its
  prereleases.
* `cmpDecimal_value`: comparing numeric identifiers is comparing the numbers
  they denote.
* `documented_chain`: the documented precedence chain is strictly ascending.
* `documented_unbounded`: the documented 20-digit against 21-digit
  comparison holds.
* `rejected_forms`: partial versions, leading zeros, a `v` prefix, empty
  identifiers, and build metadata are not versions.

Supporting lemmas:

* `not_mem_of_all`: a character failing a test is not in a text whose
  characters all pass it.
* `numeric_clean`: a numeric identifier contains no dot and no hyphen.
* `numeric_ident`: a numeric identifier is non-empty and consists of digits,
  which are identifier characters.
* `parseIdent_spec`: a classified identifier spells the input and is well
  formed.
* `parseIdent_text`: a well-formed identifier is classified back from its
  spelling.
* `parseIdents_spec`: classified identifiers spell the inputs and are well
  formed.
* `parseIdents_text`: well-formed identifiers are classified back from their
  spellings.
* `ident_clean`: a well-formed identifier contains no dot.
* `strictDecimal`: the order on numeric identifiers is strict.
* `strictIdent`: the order on prerelease identifiers is strict.
* `strictPre`: the order on prerelease lists is strict.
* `value_lt`: a text of `n` digits denotes a number below `10 ^ n`.
* `cmpNat_add`: adding the same number to both sides does not change a
  comparison.
* `cmpList_value`: digit texts of equal length compare as the numbers they
  denote.
* `value_ge`: a numeric identifier of `n + 1` digits with `n > 0` denotes at
  least `10 ^ n`.
* `shorter_smaller`: a shorter numeric identifier denotes a smaller number.
-/

namespace Hub.Retention.Semver

/-! ## Versions -/

/-- An ASCII decimal digit. -/
def isDigit (c : Nat) : Bool :=
  decide (48 ≤ c) && decide (c ≤ 57)

/-- A character allowed in a prerelease or build identifier: an ASCII letter,
a digit, or a hyphen. -/
def isIdentChar (c : Nat) : Bool :=
  isDigit c || (decide (65 ≤ c) && decide (c ≤ 90)) || (decide (97 ≤ c) && decide (c ≤ 122))
    || c == 45

/-- No leading zero: a single digit, or a first digit other than `0`. -/
def noLeadingZero : Text → Bool
  | [] => false
  | [_] => true
  | c :: _ => c != 48

/-- A numeric identifier: one or more digits with no leading zero. -/
def isNumeric (digits : Text) : Bool :=
  digits.all isDigit && noLeadingZero digits

/-- One prerelease identifier. -/
inductive Ident where
  /-- A numeric identifier, kept as its digits. -/
  | num (digits : Text)
  /-- An identifier with at least one letter or hyphen. -/
  | alpha (chars : Text)
  deriving DecidableEq, Repr

/-- The spelling of an identifier. -/
def Ident.text : Ident → Text
  | .num digits => digits
  | .alpha chars => chars

/-- A well-formed identifier: a numeric identifier without a leading zero, or
a non-empty identifier that is not all digits. -/
def Ident.WF : Ident → Bool
  | .num digits => isNumeric digits
  | .alpha chars => !chars.isEmpty && chars.all isIdentChar && !chars.all isDigit

/-- A SemVer version without build metadata. -/
structure Version where
  /-- The major number's digits. -/
  major : Text
  /-- The minor number's digits. -/
  minor : Text
  /-- The patch number's digits. -/
  patch : Text
  /-- The prerelease identifiers; empty for a release. -/
  pre : List Ident
  deriving DecidableEq, Repr

/-- A well-formed version: three numeric identifiers and well-formed
prerelease identifiers. Every parsed version is well formed. -/
def Version.WF (v : Version) : Bool :=
  isNumeric v.major && isNumeric v.minor && isNumeric v.patch && v.pre.all Ident.WF

/-- Whether the version has a prerelease component. -/
def Version.isPrerelease (v : Version) : Bool :=
  !v.pre.isEmpty

/-! ## Parsing and rendering -/

/-- Classifies one prerelease identifier. All-digit identifiers must have no
leading zero. -/
def parseIdent (value : Text) : Option Ident :=
  if value.isEmpty || !value.all isIdentChar then none
  else if value.all isDigit then (if isNumeric value then some (.num value) else none)
  else some (.alpha value)

/-- Classifies each identifier; fails if any one is invalid. -/
def parseIdents : List Text → Option (List Ident)
  | [] => some []
  | value :: rest =>
    match parseIdent value, parseIdents rest with
    | some ident, some idents => some (ident :: idents)
    | _, _ => none

/-- The prerelease identifiers after the first hyphen, if there is one. -/
def parsePre : Option Text → Option (List Ident)
  | none => some []
  | some value => parseIdents (splitOn 46 value)

/-- Parses one complete version without build metadata. The core is the text
before the first hyphen and must be exactly three numeric identifiers. -/
def parse (value : Text) : Option Version :=
  match splitOn 46 (splitFirst 45 value).1 with
  | [major, minor, patch] =>
    if isNumeric major && isNumeric minor && isNumeric patch then
      (parsePre (splitFirst 45 value).2).map (Version.mk major minor patch)
    else none
  | _ => none

/-- The prerelease suffix: nothing for a release, otherwise a hyphen and the
dot-separated identifiers. -/
def renderPre : List Ident → Text
  | [] => []
  | ident :: rest => 45 :: join [46] ((ident :: rest).map Ident.text)

/-- The canonical spelling. -/
def render (v : Version) : Text :=
  v.major ++ 46 :: (v.minor ++ 46 :: (v.patch ++ renderPre v.pre))

/-- Valid build metadata: dot-separated non-empty identifiers. -/
def validBuild (build : Text) : Bool :=
  (splitOn 46 build).all (fun ident => !ident.isEmpty && ident.all isIdentChar)

/-- Parses a release tag: a version optionally followed by `+` and build
metadata. The metadata must be valid and is not part of the version. -/
def parseTag (tag : Text) : Option Version :=
  match (splitFirst 43 tag).2 with
  | none => parse (splitFirst 43 tag).1
  | some build => if validBuild build then parse (splitFirst 43 tag).1 else none

/-! ## Round trip -/

/-- A character failing a test is not in a text whose characters all pass it.
-/
theorem not_mem_of_all {p : Nat → Bool} {value : Text} {c : Nat} (all : value.all p = true)
    (fails : p c = false) : c ∉ value := by
  intro member
  have holds := List.all_eq_true.mp all c member
  rw [fails] at holds
  exact absurd holds (by simp)

/-- A numeric identifier contains no dot and no hyphen. -/
theorem numeric_clean {digits : Text} (numeric : isNumeric digits = true) :
    46 ∉ digits ∧ 45 ∉ digits := by
  simp only [isNumeric, Bool.and_eq_true] at numeric
  exact ⟨not_mem_of_all numeric.1 (by decide), not_mem_of_all numeric.1 (by decide)⟩

/-- A numeric identifier is non-empty and consists of digits, which are
identifier characters. -/
theorem numeric_ident {digits : Text} (numeric : isNumeric digits = true) :
    digits.isEmpty = false ∧ digits.all isIdentChar = true ∧ digits.all isDigit = true := by
  simp only [isNumeric, Bool.and_eq_true] at numeric
  refine ⟨?_, ?_, numeric.1⟩
  · cases digits <;> simp_all [noLeadingZero]
  · rw [List.all_eq_true] at *
    intro c member
    have digit := numeric.1 c member
    simp [isIdentChar, digit]

/-- A classified identifier spells the input and is well formed. -/
theorem parseIdent_spec {value : Text} {ident : Ident} (parsed : parseIdent value = some ident) :
    ident.text = value ∧ ident.WF = true := by
  simp only [parseIdent] at parsed
  split at parsed
  · simp at parsed
  · rename_i valid
    simp only [Bool.or_eq_true, Bool.not_eq_true', not_or, Bool.not_eq_false] at valid
    split at parsed
    · split at parsed
      · rename_i numeric
        simp only [Option.some.injEq] at parsed
        rw [← parsed]; exact ⟨rfl, numeric⟩
      · simp at parsed
    · rename_i mixed
      simp only [Option.some.injEq] at parsed
      rw [← parsed]
      refine ⟨rfl, ?_⟩
      simp only [Ident.WF, Bool.and_eq_true, Bool.not_eq_true']
      exact ⟨⟨by simpa using valid.1, valid.2⟩, by simpa using mixed⟩

/-- A well-formed identifier is classified back from its spelling. -/
theorem parseIdent_text {ident : Ident} (wf : ident.WF = true) :
    parseIdent ident.text = some ident := by
  cases ident with
  | num digits =>
    have facts := numeric_ident wf
    simp only [Ident.WF] at wf
    simp [parseIdent, Ident.text, facts.1, facts.2.1, facts.2.2, wf]
  | alpha chars =>
    simp only [Ident.WF, Bool.and_eq_true, Bool.not_eq_true'] at wf
    simp [parseIdent, Ident.text, wf.1.1, wf.1.2, wf.2]

/-- Classified identifiers spell the inputs and are well formed. -/
theorem parseIdents_spec {values : List Text} {idents : List Ident}
    (parsed : parseIdents values = some idents) :
    idents.map Ident.text = values ∧ idents.all Ident.WF = true := by
  induction values generalizing idents with
  | nil =>
    simp only [parseIdents, Option.some.injEq] at parsed
    rw [← parsed]; exact ⟨rfl, rfl⟩
  | cons value rest ih =>
    simp only [parseIdents] at parsed
    split at parsed
    · rename_i ident tail first others
      simp only [Option.some.injEq] at parsed
      have head := parseIdent_spec first
      have more := ih others
      rw [← parsed]
      simp [head.1, head.2, more.1, more.2]
    · simp at parsed

/-- Well-formed identifiers are classified back from their spellings. -/
theorem parseIdents_text {idents : List Ident} (wf : idents.all Ident.WF = true) :
    parseIdents (idents.map Ident.text) = some idents := by
  induction idents with
  | nil => rfl
  | cons ident rest ih =>
    simp only [List.all_cons, Bool.and_eq_true] at wf
    simp [parseIdents, parseIdent_text wf.1, ih wf.2]

/-- A well-formed identifier contains no dot. -/
theorem ident_clean {ident : Ident} (wf : ident.WF = true) : 46 ∉ ident.text := by
  cases ident with
  | num digits => exact (numeric_clean wf).1
  | alpha chars =>
    simp only [Ident.WF, Bool.and_eq_true] at wf
    exact not_mem_of_all wf.1.2 (by decide)

/-- Text that parses is the canonical spelling of its version, so accepted
text needs no normalization. -/
theorem parse_render {value : Text} {v : Version} (parsed : parse value = some v) :
    render v = value := by
  simp only [parse] at parsed
  split at parsed
  · rename_i major minor patch core
    split at parsed
    · have joined := join_splitOn 46 (splitFirst 45 value).1
      rw [core] at joined
      simp only [join, List.append_assoc, List.singleton_append] at joined
      cases tail : (splitFirst 45 value).2 with
      | none =>
        rw [tail] at parsed
        simp only [parsePre, Option.map_some, Option.some.injEq] at parsed
        have whole := (splitFirst_none 45 (before := (splitFirst 45 value).1)
          (by rw [← tail])).1
        rw [← parsed]
        simp only [render, renderPre, List.append_nil]
        rw [joined, ← whole]
      | some suffix =>
        rw [tail] at parsed
        simp only [parsePre, Option.map_eq_some_iff] at parsed
        obtain ⟨idents, found, built⟩ := parsed
        have spec := (parseIdents_spec found).1
        have whole := splitFirst_some 45 (before := (splitFirst 45 value).1) (after := suffix)
          (by rw [← tail])
        rw [← built]
        cases idents with
        | nil =>
          simp only [List.map_nil] at spec
          exact absurd spec.symm (splitOn_ne_nil 46 suffix)
        | cons ident rest =>
          simp only [render, renderPre]
          rw [spec, join_splitOn, whole, ← joined]
          simp
    · simp at parsed
  · simp at parsed

/-- Every parsed version is well formed. -/
theorem parse_wf {value : Text} {v : Version} (parsed : parse value = some v) : v.WF = true := by
  simp only [parse] at parsed
  split at parsed
  · split at parsed
    · rename_i numeric
      cases tail : (splitFirst 45 value).2 with
      | none =>
        rw [tail] at parsed
        simp only [parsePre, Option.map_some, Option.some.injEq] at parsed
        rw [← parsed]
        simpa [Version.WF] using numeric
      | some suffix =>
        rw [tail] at parsed
        simp only [parsePre, Option.map_eq_some_iff] at parsed
        obtain ⟨idents, found, built⟩ := parsed
        rw [← built]
        simp only [Version.WF, (parseIdents_spec found).2, Bool.and_true]
        exact numeric
    · simp at parsed
  · simp at parsed

/-- The canonical spelling of a well-formed version parses back to it. -/
theorem render_parse {v : Version} (wf : v.WF = true) : parse (render v) = some v := by
  obtain ⟨major, minor, patch, pre⟩ := v
  simp only [Version.WF, Bool.and_eq_true] at wf
  obtain ⟨⟨⟨hMajor, hMinor⟩, hPatch⟩, hPre⟩ := wf
  have core : splitOn 46 (major ++ 46 :: (minor ++ 46 :: patch)) = [major, minor, patch] := by
    rw [splitOn_append 46 _ (numeric_clean hMajor).1, splitOn_append 46 _ (numeric_clean hMinor).1,
      splitOn_clean 46 (numeric_clean hPatch).1]
  have clean : 45 ∉ major ++ 46 :: (minor ++ 46 :: patch) := by
    simp only [List.mem_append, List.mem_cons, not_or]
    exact ⟨(numeric_clean hMajor).2, by decide, (numeric_clean hMinor).2, by decide,
      (numeric_clean hPatch).2⟩
  cases pre with
  | nil =>
    have shape : render ⟨major, minor, patch, []⟩ = major ++ 46 :: (minor ++ 46 :: patch) := by
      simp [render, renderPre]
    rw [shape]
    simp [parse, splitFirst_clean 45 clean, core, hMajor, hMinor, hPatch, parsePre]
  | cons ident rest =>
    have shape : render ⟨major, minor, patch, ident :: rest⟩ =
        (major ++ 46 :: (minor ++ 46 :: patch)) ++
          45 :: join [46] ((ident :: rest).map Ident.text) := by
      simp [render, renderPre]
    have pieces : splitOn 46 (join [46] ((ident :: rest).map Ident.text)) =
        (ident :: rest).map Ident.text := by
      apply splitOn_join 46 (by simp)
      intro piece member
      obtain ⟨source, inside, same⟩ := List.mem_map.mp member
      rw [← same]
      exact ident_clean (List.all_eq_true.mp hPre source inside)
    rw [shape]
    simp only [parse, splitFirst_append 45 _ clean, core, hMajor, hMinor, hPatch, parsePre, pieces,
      parseIdents_text hPre, Bool.and_self, ite_true, Option.map_some]

/-- Well-formed versions with the same spelling are the same version. -/
theorem render_injective {v w : Version} (hv : v.WF = true) (hw : w.WF = true)
    (same : render v = render w) : v = w := by
  have parsed := render_parse hv
  rw [same, render_parse hw] at parsed
  exact (Option.some.inj parsed).symm

/-- A tag without `+` is parsed as a plain version. -/
theorem parseTag_plain {tag : Text} (clean : 43 ∉ tag) : parseTag tag = parse tag := by
  simp [parseTag, splitFirst_clean 43 clean]

/-- Valid build metadata is checked and dropped: the tag is the version
before the `+`. -/
theorem parseTag_build {value build : Text} (clean : 43 ∉ value) (valid : validBuild build = true) :
    parseTag (value ++ 43 :: build) = parse value := by
  simp [parseTag, splitFirst_append 43 build clean, valid]

/-! ## Precedence -/

/-- Compares two numeric identifiers: fewer digits is smaller, then digit by
digit. -/
def cmpDecimal (a b : Text) : Ordering :=
  (cmpNat a.length b.length).then (cmpList cmpNat a b)

/-- Compares two prerelease identifiers: numeric below alphanumeric, numeric
by value, alphanumeric by bytes. -/
def Ident.cmp : Ident → Ident → Ordering
  | .num a, .num b => cmpDecimal a b
  | .num _, .alpha _ => .lt
  | .alpha _, .num _ => .gt
  | .alpha a, .alpha b => cmpList cmpNat a b

/-- A release ranks above a prerelease of the same core. -/
def releaseRank : List Ident → Nat
  | [] => 1
  | _ :: _ => 0

/-- Compares two prerelease lists: a release above any prerelease, then
identifier by identifier with a proper prefix first. -/
def cmpPre (a b : List Ident) : Ordering :=
  (cmpNat (releaseRank a) (releaseRank b)).then (cmpList Ident.cmp a b)

/-- SemVer precedence of `v` relative to `w`. -/
def precedence (v w : Version) : Ordering :=
  (cmpDecimal v.major w.major).then
    ((cmpDecimal v.minor w.minor).then
      ((cmpDecimal v.patch w.patch).then (cmpPre v.pre w.pre)))

/-- The order on numeric identifiers is strict. -/
theorem strictDecimal : StrictOrder cmpDecimal :=
  (strictNat.lexPair strictNat.list).pull (fun digits : Text => (digits.length, digits))
    (fun _ _ same => (Prod.mk.inj same).2)

/-- The sort key of an identifier: kind, digit count for numerics, text. -/
def Ident.key : Ident → Nat × (Nat × Text)
  | .num digits => (0, digits.length, digits)
  | .alpha chars => (1, 0, chars)

/-- The order on prerelease identifiers is strict. -/
theorem strictIdent : StrictOrder Ident.cmp := by
  have keyed : Ident.cmp = fun a b =>
      lexPair cmpNat (lexPair cmpNat (cmpList cmpNat)) a.key b.key := by
    funext a b
    cases a <;> cases b <;> rfl
  rw [keyed]
  refine (strictNat.lexPair (strictNat.lexPair strictNat.list)).pull Ident.key ?_
  intro a b same
  cases a <;> cases b <;> simp_all [Ident.key]

/-- The order on prerelease lists is strict. -/
theorem strictPre : StrictOrder cmpPre :=
  (strictNat.lexPair strictIdent.list).pull (fun pre : List Ident => (releaseRank pre, pre))
    (fun _ _ same => (Prod.mk.inj same).2)

/-- Precedence is a strict total order: reflexive, total, transitive, and
two versions tie only when they are the same version. -/
theorem precedence_strict : StrictOrder precedence :=
  (strictDecimal.lexPair (strictDecimal.lexPair (strictDecimal.lexPair strictPre))).pull
    (fun v : Version => (v.major, v.minor, v.patch, v.pre))
    (fun v w same => by
      cases v; cases w
      simp only [Prod.mk.injEq] at same
      simp [same])

/-- A version has the same precedence as itself. -/
theorem precedence_refl (v : Version) : precedence v v = .eq :=
  precedence_strict.refl v

/-- Any two versions are comparable. -/
theorem precedence_total (v w : Version) : precedence v w ≠ .gt ∨ precedence w v ≠ .gt := by
  rw [precedence_strict.swap v w]
  cases precedence v w <;> simp [Ordering.swap]

/-- "Not newer than" is transitive. -/
theorem precedence_trans {u v w : Version} (first : precedence u v ≠ .gt)
    (second : precedence v w ≠ .gt) : precedence u w ≠ .gt :=
  precedence_strict.trans u v w first second

/-- Versions of equal precedence are the same version. -/
theorem precedence_antisymm {v w : Version} (same : precedence v w = .eq) : v = w :=
  precedence_strict.eq v w same

/-- A release is newer than every prerelease of the same core. -/
theorem release_above_prerelease (major minor patch : Text) (ident : Ident) (rest : List Ident) :
    precedence ⟨major, minor, patch, ident :: rest⟩ ⟨major, minor, patch, []⟩ = .lt := by
  simp [precedence, strictDecimal.refl, Ordering.then, cmpPre, releaseRank, cmpNat]

/-! ## Numeric identifiers denote numbers -/

/-- The number a digit text denotes. -/
def value : Text → Nat
  | [] => 0
  | c :: rest => (c - 48) * 10 ^ rest.length + value rest

/-- A text of `n` digits denotes a number below `10 ^ n`. -/
theorem value_lt {digits : Text} (all : digits.all isDigit = true) :
    value digits < 10 ^ digits.length := by
  induction digits with
  | nil => simp [value]
  | cons c rest ih =>
    simp only [List.all_cons, Bool.and_eq_true, isDigit, decide_eq_true_eq] at all
    have tail := ih all.2
    have step : (c - 48 + 1) * 10 ^ rest.length ≤ 10 * 10 ^ rest.length :=
      Nat.mul_le_mul_right _ (by omega)
    rw [Nat.succ_mul] at step
    simp only [value, List.length_cons, Nat.pow_succ]
    omega

/-- Adding the same number to both sides does not change a comparison. -/
theorem cmpNat_add (k a b : Nat) : cmpNat (k + a) (k + b) = cmpNat a b := by
  by_cases lt : a < b <;> by_cases eq : a = b <;> simp [cmpNat, lt, eq]

/-- Digit texts of equal length compare as the numbers they denote. -/
theorem cmpList_value {a b : Text} (ha : a.all isDigit = true) (hb : b.all isDigit = true)
    (same : a.length = b.length) : cmpList cmpNat a b = cmpNat (value a) (value b) := by
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => rfl
    | cons _ _ => simp at same
  | cons x xs ih =>
    cases b with
    | nil => simp at same
    | cons y ys =>
      simp only [List.length_cons, Nat.add_right_cancel_iff] at same
      simp only [List.all_cons, Bool.and_eq_true, isDigit, decide_eq_true_eq] at ha hb
      have tail := ih ha.2 hb.2 same
      have boundX := value_lt ha.2
      have boundY := value_lt hb.2
      rw [same] at boundX
      simp only [cmpList, value, tail, same]
      by_cases lt : x < y
      · have step : (x - 48 + 1) * 10 ^ ys.length ≤ (y - 48) * 10 ^ ys.length :=
          Nat.mul_le_mul_right _ (by omega)
        rw [Nat.succ_mul] at step
        have first : cmpNat x y = .lt := by simp [cmpNat, lt]
        have total :
            (x - 48) * 10 ^ ys.length + value xs < (y - 48) * 10 ^ ys.length + value ys := by
          omega
        rw [first]
        simp [Ordering.then, cmpNat, total]
      · by_cases eq : x = y
        · subst eq
          have first : cmpNat x x = .eq := strictNat.refl x
          rw [first]
          exact (cmpNat_add _ _ _).symm
        · have step : (y - 48 + 1) * 10 ^ ys.length ≤ (x - 48) * 10 ^ ys.length :=
            Nat.mul_le_mul_right _ (by omega)
          rw [Nat.succ_mul] at step
          have first : cmpNat x y = .gt := by simp [cmpNat, lt, eq]
          have notLt :
              ¬ (x - 48) * 10 ^ ys.length + value xs < (y - 48) * 10 ^ ys.length + value ys := by
            omega
          have notEq :
              (x - 48) * 10 ^ ys.length + value xs ≠ (y - 48) * 10 ^ ys.length + value ys := by
            omega
          rw [first]
          simp [Ordering.then, cmpNat, notLt, notEq]

/-- A numeric identifier of `n + 1` digits with `n > 0` denotes at least `10 ^
n`. -/
theorem value_ge {c : Nat} {rest : Text} (numeric : isNumeric (c :: rest) = true)
    (long : rest ≠ []) : 10 ^ rest.length ≤ value (c :: rest) := by
  simp only [isNumeric, List.all_cons, Bool.and_eq_true, isDigit, decide_eq_true_eq] at numeric
  have leading : c ≠ 48 := by
    cases rest with
    | nil => exact absurd rfl long
    | cons _ _ => simpa [noLeadingZero] using numeric.2
  have step : 1 * 10 ^ rest.length ≤ (c - 48) * 10 ^ rest.length :=
    Nat.mul_le_mul_right _ (by omega)
  simp only [value]
  omega

/-- A shorter numeric identifier denotes a smaller number. -/
theorem shorter_smaller {a b : Text} (ha : isNumeric a = true) (hb : isNumeric b = true)
    (shorter : a.length < b.length) : value a < value b := by
  have boundA : value a < 10 ^ a.length := by
    simp only [isNumeric, Bool.and_eq_true] at ha
    exact value_lt ha.1
  cases b with
  | nil => simp at shorter
  | cons c rest =>
    have long : rest ≠ [] := by
      intro empty
      rw [empty] at shorter
      cases a with
      | nil => simp [isNumeric, noLeadingZero] at ha
      | cons _ _ => simp at shorter
    have boundB := value_ge hb long
    have mono : 10 ^ a.length ≤ 10 ^ rest.length :=
      Nat.pow_le_pow_right (by decide) (by simp only [List.length_cons] at shorter; omega)
    omega

/-- Comparing two numeric identifiers is comparing the numbers they denote,
at any size. -/
theorem cmpDecimal_value {a b : Text} (ha : isNumeric a = true) (hb : isNumeric b = true) :
    cmpDecimal a b = cmpNat (value a) (value b) := by
  simp only [cmpDecimal]
  by_cases lt : a.length < b.length
  · have smaller := shorter_smaller ha hb lt
    simp [cmpNat, lt, smaller, Ordering.then]
  · by_cases eq : a.length = b.length
    · have digitsA : a.all isDigit = true := by
        simp only [isNumeric, Bool.and_eq_true] at ha; exact ha.1
      have digitsB : b.all isDigit = true := by
        simp only [isNumeric, Bool.and_eq_true] at hb; exact hb.1
      rw [cmpList_value digitsA digitsB eq]
      simp [cmpNat, eq, Ordering.then]
    · have larger := shorter_smaller hb ha (by omega)
      have notLt : ¬ value a < value b := by omega
      have notEq : value a ≠ value b := by omega
      simp [cmpNat, lt, eq, notLt, notEq, Ordering.then]

/-! ## Documented vectors -/

/-- Whether each version is strictly older than the next. -/
def ascending : List Version → Bool
  | v :: w :: rest => precedence v w == .lt && ascending (w :: rest)
  | _ => true

/-- The documented precedence chain, oldest first. -/
def documentedChain : List Text :=
  [text "1.0.0-alpha", text "1.0.0-alpha.1", text "1.0.0-alpha.beta", text "1.0.0-beta",
    text "1.0.0-beta.2", text "1.0.0-beta.11", text "1.0.0-rc.1", text "1.0.0"]

/-- Every entry of the documented chain is a version, and the chain is
strictly ascending. -/
theorem documented_chain :
    (documentedChain.map parse).all Option.isSome = true ∧
      ascending (documentedChain.filterMap parse) = true := by
  decide

/-- The documented unbounded comparison: a 20-digit numeric prerelease
identifier is older than a 21-digit one, on a major number above 64 bits. -/
theorem documented_unbounded :
    (do
      let low ← parse (text "18446744073709551616.0.0-99999999999999999999")
      let high ← parse (text "18446744073709551616.0.0-100000000000000000000")
      pure (precedence low high)) = some .lt := by
  decide

/-- Texts that are not versions: partial, leading zero, prefixed, an empty
identifier, a leading-zero numeric prerelease, and build metadata. -/
theorem rejected_forms :
    ([text "", text "1", text "1.2", text "1.2.3.4", text "01.2.3", text "v1.2.3",
      text "1.2.3-", text "1.2.3-a..b", text "1.2.3-01", text "1.2.3+build",
      text " 1.2.3"].map parse).all Option.isNone = true := by
  decide

end Hub.Retention.Semver
