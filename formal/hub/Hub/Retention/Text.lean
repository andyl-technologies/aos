import Hub.Base

/-!
# Text and splitting

The retention grammar and the route matcher are defined over characters, and
their tie-breaks are defined over bytes. This module fixes one representation
for both: `Text` is a list of Unicode scalar values. Every text these kernels
accept is ASCII, so for accepted input the scalar values are also the UTF-8
bytes, and comparing two accepted texts element by element is comparing their
bytes. `text "1.0.0"` writes a literal.

The splitting functions mirror the ones the implementation uses:

* `splitOn sep` splits at every separator and always returns at least one
  piece (an empty text yields one empty piece), like Rust's `str::split`;
* `splitFirst sep` splits at the first separator only, like `split_once`;
* `splitBars` splits at each `||`, scanning left to right without overlap;
* `join sep` puts pieces back together with a separator between them; and
* `trim` removes spaces and horizontal tabs from both ends.

## Theorems

* `splitOn_ne_nil`: a split always yields at least one piece.
* `splitOn_clean`, `splitOn_append`, `splitOn_join`: splitting a join of
  separator-free pieces returns the pieces.
* `join_splitOn`: joining the pieces of a split returns the original text.
* `splitFirst_some`, `splitFirst_none`: what a first split says about the
  text.
* `splitFirst_append`, `splitFirst_clean`: the first split of a text whose
  prefix has no separator.
* `splitBars_join`: splitting a `||` join of bar-free pieces returns the
  pieces.
* `splitBars_ne_nil`: a `||` split always yields at least one piece.
* `mem_join`, `join_ne_nil`: a character of a join comes from the separator
  or a piece, and a join that starts with a non-empty piece is non-empty.
* `trim_clean`: trimming a text with no space or tab changes nothing.

Supporting lemmas:

* `join_consHead`: adding a character to the first piece adds it to the join.
* `splitBars_cons`: a character other than a bar joins the first `||` piece.
* `splitBars_clean`: a text without a bar is one `||` piece.
* `splitBars_append`: a bar-free prefix followed by `||` is the first piece.
* `dropWhile_clean`: dropping a prefix of matching characters changes nothing
  when none match.
-/

namespace Hub.Retention

/-- Text as Unicode scalar values. Accepted text is ASCII, so these are also
its UTF-8 bytes. -/
abbrev Text := List Nat

/-- The text of a string literal. -/
def text (literal : String) : Text :=
  literal.toList.map Char.toNat

/-- Adds a character to the front of the first piece. -/
def consHead (c : Nat) : List Text → List Text
  | [] => [[c]]
  | first :: rest => (c :: first) :: rest

/-- Splits at every occurrence of `sep`. The result is never empty. -/
def splitOn (sep : Nat) : Text → List Text
  | [] => [[]]
  | c :: rest => if c = sep then [] :: splitOn sep rest else consHead c (splitOn sep rest)

/-- Joins pieces with `sep` between each adjacent pair. -/
def join (sep : Text) : List Text → Text
  | [] => []
  | [piece] => piece
  | piece :: next :: rest => piece ++ sep ++ join sep (next :: rest)

/-- Splits at the first occurrence of `sep`: the text before it and, if the
separator occurs, the text after it. -/
def splitFirst (sep : Nat) : Text → Text × Option Text
  | [] => ([], none)
  | c :: rest =>
    if c = sep then ([], some rest)
    else ((c :: (splitFirst sep rest).1), (splitFirst sep rest).2)

/-- Splits at each `||`, scanning left to right. A lone `|` stays in its
piece. -/
def splitBars : Text → List Text
  | [] => [[]]
  | [c] => [[c]]
  | a :: b :: rest =>
    if a = 124 ∧ b = 124 then [] :: splitBars rest else consHead a (splitBars (b :: rest))

/-- Space or horizontal tab: the only whitespace the grammars allow. -/
def isOws (c : Nat) : Bool :=
  c == 32 || c == 9

/-- Removes spaces and tabs from both ends. -/
def trim (value : Text) : Text :=
  (((value.dropWhile isOws).reverse).dropWhile isOws).reverse

/-! ## Splitting and joining -/

/-- A split always yields at least one piece. -/
theorem splitOn_ne_nil (sep : Nat) (value : Text) : splitOn sep value ≠ [] := by
  cases value with
  | nil => simp [splitOn]
  | cons c rest =>
    simp only [splitOn]
    split
    · simp
    · cases splitOn sep rest <;> simp [consHead]

/-- A text without the separator is one piece. -/
theorem splitOn_clean (sep : Nat) {piece : Text} (clean : sep ∉ piece) :
    splitOn sep piece = [piece] := by
  induction piece with
  | nil => rfl
  | cons c rest ih =>
    simp only [List.mem_cons, not_or] at clean
    have differs : c ≠ sep := fun same => clean.1 same.symm
    simp [splitOn, differs, ih clean.2, consHead]

/-- A separator-free prefix followed by the separator is the first piece. -/
theorem splitOn_append (sep : Nat) {piece : Text} (rest : Text) (clean : sep ∉ piece) :
    splitOn sep (piece ++ sep :: rest) = piece :: splitOn sep rest := by
  induction piece with
  | nil => simp [splitOn]
  | cons c tail ih =>
    simp only [List.mem_cons, not_or] at clean
    have differs : c ≠ sep := fun same => clean.1 same.symm
    simp [splitOn, differs, ih clean.2, consHead]

/-- Splitting a join of separator-free pieces returns the pieces. -/
theorem splitOn_join (sep : Nat) {pieces : List Text} (some : pieces ≠ [])
    (clean : ∀ piece ∈ pieces, sep ∉ piece) : splitOn sep (join [sep] pieces) = pieces := by
  induction pieces with
  | nil => exact absurd rfl some
  | cons piece rest ih =>
    cases rest with
    | nil => exact splitOn_clean sep (clean piece (by simp))
    | cons next rest =>
      have tail := ih (by simp) (fun p member => clean p (List.mem_cons_of_mem _ member))
      simp only [join, List.append_assoc, List.singleton_append]
      rw [splitOn_append sep _ (clean piece (by simp)), tail]

/-- Adding a character to the first piece adds it to the join. -/
theorem join_consHead (sep : Text) (c : Nat) {pieces : List Text} (some : pieces ≠ []) :
    join sep (consHead c pieces) = c :: join sep pieces := by
  cases pieces with
  | nil => exact absurd rfl some
  | cons first rest => cases rest <;> simp [consHead, join]

/-- Joining the pieces of a split returns the original text. -/
theorem join_splitOn (sep : Nat) (value : Text) : join [sep] (splitOn sep value) = value := by
  induction value with
  | nil => rfl
  | cons c rest ih =>
    simp only [splitOn]
    split
    · rename_i same
      cases pieces : splitOn sep rest with
      | nil => exact absurd pieces (splitOn_ne_nil sep rest)
      | cons first more =>
        rw [pieces] at ih
        simp [join, ih, same]
    · rw [join_consHead _ _ (splitOn_ne_nil sep rest), ih]

/-- A first split that found the separator names the text on each side. -/
theorem splitFirst_some (sep : Nat) {value before after : Text}
    (split : splitFirst sep value = (before, some after)) : value = before ++ sep :: after := by
  induction value generalizing before with
  | nil => simp [splitFirst] at split
  | cons c rest ih =>
    simp only [splitFirst] at split
    split at split
    · rename_i same
      simp only [Prod.mk.injEq, Option.some.injEq] at split
      rw [← split.1, ← split.2, same]; rfl
    · simp only [Prod.mk.injEq] at split
      have tail := ih (before := (splitFirst sep rest).1) (by rw [← split.2])
      rw [← split.1, List.cons_append, ← tail]

/-- A first split that found no separator returns the whole text, and the
text has no separator. -/
theorem splitFirst_none (sep : Nat) {value before : Text}
    (split : splitFirst sep value = (before, none)) : value = before ∧ sep ∉ value := by
  induction value generalizing before with
  | nil => simp [splitFirst] at split; simp [split]
  | cons c rest ih =>
    simp only [splitFirst] at split
    split at split
    · simp at split
    · rename_i differs
      simp only [Prod.mk.injEq] at split
      have tail := ih (before := (splitFirst sep rest).1) (by rw [← split.2])
      refine ⟨by rw [← split.1, ← tail.1], ?_⟩
      simp only [List.mem_cons, not_or]
      exact ⟨fun same => differs same.symm, tail.2⟩

/-- The first split of a separator-free prefix followed by the separator. -/
theorem splitFirst_append (sep : Nat) {before : Text} (after : Text) (clean : sep ∉ before) :
    splitFirst sep (before ++ sep :: after) = (before, some after) := by
  induction before with
  | nil => simp [splitFirst]
  | cons c rest ih =>
    simp only [List.mem_cons, not_or] at clean
    have differs : c ≠ sep := fun same => clean.1 same.symm
    simp [splitFirst, differs, ih clean.2]

/-- The first split of a separator-free text. -/
theorem splitFirst_clean (sep : Nat) {value : Text} (clean : sep ∉ value) :
    splitFirst sep value = (value, none) := by
  induction value with
  | nil => rfl
  | cons c rest ih =>
    simp only [List.mem_cons, not_or] at clean
    have differs : c ≠ sep := fun same => clean.1 same.symm
    simp [splitFirst, differs, ih clean.2]

/-- A character other than a bar joins the first `||` piece. -/
theorem splitBars_cons {c : Nat} (differs : c ≠ 124) (value : Text) :
    splitBars (c :: value) = consHead c (splitBars value) := by
  cases value with
  | nil => rfl
  | cons next rest => simp [splitBars, differs]

/-- A text without a bar is one `||` piece. -/
theorem splitBars_clean {piece : Text} (clean : 124 ∉ piece) : splitBars piece = [piece] := by
  induction piece with
  | nil => rfl
  | cons c rest ih =>
    simp only [List.mem_cons, not_or] at clean
    rw [splitBars_cons (fun same => clean.1 same.symm), ih clean.2]; rfl

/-- A bar-free prefix followed by `||` is the first piece. -/
theorem splitBars_append {piece : Text} (rest : Text) (clean : 124 ∉ piece) :
    splitBars (piece ++ 124 :: 124 :: rest) = piece :: splitBars rest := by
  induction piece with
  | nil => simp [splitBars]
  | cons c tail ih =>
    simp only [List.mem_cons, not_or] at clean
    rw [List.cons_append, splitBars_cons (fun same => clean.1 same.symm), ih clean.2]; rfl

/-- Splitting a `||` join of bar-free pieces returns the pieces. -/
theorem splitBars_join {pieces : List Text} (some : pieces ≠ [])
    (clean : ∀ piece ∈ pieces, 124 ∉ piece) : splitBars (join [124, 124] pieces) = pieces := by
  induction pieces with
  | nil => exact absurd rfl some
  | cons piece rest ih =>
    cases rest with
    | nil => exact splitBars_clean (clean piece (by simp))
    | cons next rest =>
      have tail := ih (by simp) (fun p member => clean p (List.mem_cons_of_mem _ member))
      simp only [join, List.append_assoc, List.cons_append, List.nil_append]
      rw [splitBars_append _ (clean piece (by simp)), tail]

/-- A `||` split always yields at least one piece. -/
theorem splitBars_ne_nil : ∀ value : Text, splitBars value ≠ []
  | [] => by simp [splitBars]
  | [_] => by simp [splitBars]
  | a :: b :: rest => by
    simp only [splitBars]
    split
    · simp
    · cases splitBars (b :: rest) <;> simp [consHead]

/-- A character of a join comes from the separator or from one piece. -/
theorem mem_join {sep : Text} {c : Nat} :
    ∀ {pieces : List Text}, c ∈ join sep pieces → c ∈ sep ∨ ∃ piece ∈ pieces, c ∈ piece
  | [], member => by simp [join] at member
  | [piece], member => .inr ⟨piece, by simp, member⟩
  | piece :: next :: rest, member => by
    simp only [join, List.mem_append] at member
    rcases member with (inside | inside) | inside
    · exact .inr ⟨piece, by simp, inside⟩
    · exact .inl inside
    · rcases mem_join inside with inSep | ⟨other, listed, found⟩
      · exact .inl inSep
      · exact .inr ⟨other, List.mem_cons_of_mem _ listed, found⟩

/-- A join that starts with a non-empty piece is non-empty. -/
theorem join_ne_nil (sep : Text) {first : Text} (rest : List Text) (some : first ≠ []) :
    join sep (first :: rest) ≠ [] := by
  cases rest with
  | nil => exact some
  | cons next more => cases first <;> simp_all [join]

/-! ## Trimming -/

/-- Dropping a prefix of matching characters changes nothing when none match.
-/
theorem dropWhile_clean {p : Nat → Bool} {value : Text} (clean : ∀ c ∈ value, p c = false) :
    value.dropWhile p = value := by
  cases value with
  | nil => rfl
  | cons c rest => simp [List.dropWhile, clean c (by simp)]

/-- Trimming a text with no space or tab changes nothing. -/
theorem trim_clean {value : Text} (clean : ∀ c ∈ value, isOws c = false) : trim value = value := by
  simp only [trim]
  rw [dropWhile_clean clean, dropWhile_clean (fun c member => clean c (List.mem_reverse.mp member)),
    List.reverse_reverse]

end Hub.Retention
