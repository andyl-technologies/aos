import Hub.Retention.Semver

/-!
# The SemVer retention requirement grammar

A `semver` retention selector names the releases to keep with a requirement
such as `>=2.0.0,<3.0.0||=1.5.0`. The Hub owns this grammar instead of
borrowing a package manager's shorthand, because the native server and the
Worker must accept the same texts, store the same canonical text in the
selector digest, and match the same versions for as long as the subscription
exists.

```text
requirement = OWS conjunction *( OWS "||" OWS conjunction ) OWS
conjunction = comparator *( OWS "," OWS comparator )
comparator  = ( ">=" | "<=" | "=" | ">" | "<" ) version
version     = SemVer-2.0.0-version-without-build-metadata
OWS         = *( SP | HTAB )
```

## Design

* **Operators use longest match.** `>=` and `<=` are recognized before `>`,
  `<`, and `=`.
* **Only explicit comparators.** Caret, tilde, wildcard, partial-version,
  implicit-equality, hyphen-range, and space-separated forms are refused
  rather than given a meaning one library and not another would agree on.
* **Whitespace.** Spaces and tabs are allowed around `||`, around `,`, and at
  the ends; nowhere else. Any other whitespace character is refused before
  anything else is looked at.
* **Refusals are ordered.** Parsing reports the first problem in reading
  order, so both runtimes report the same error for the same text.
* **Canonical form.** Within each conjunction duplicate comparators are
  dropped and the rest are sorted by operator bytes and then version bytes
  (so `<`, `<=`, `=`, `>`, `>=`); conjunctions are then sorted by their
  canonical text. Repeated conjunctions are kept: the canonical form is the
  normal form of the *text*, not a minimal form of its meaning. The
  canonical text has no whitespace.
* **Prereleases are filtered first.** With `include_prereleases` false a
  prerelease candidate never matches. With it true every candidate is
  compared by ordinary precedence.

## What an implementer must do

Store `render (parse text)` in the selector digest, never the text as typed.
Evaluate `matches` on the parsed structure. Compare by `Semver.precedence`,
which ignores build metadata on the candidate tag.

## Theorems

* `canonical_idem`: canonicalizing twice is canonicalizing once.
* `canonical_satisfies`, `canonical_matches`: canonicalizing never changes
  which versions match.
* `parseRaw_wf`: a parsed requirement has at least one conjunction, each
  with at least one comparator, and only well-formed versions.
* `parse_matches`: the stored requirement matches exactly the versions the
  typed text does.
* `parseRaw_render`: the canonical text of a well-formed requirement parses
  to the same structure.
* `parse_render`: the canonical text of a parsed requirement parses to
  itself, so a stored expression is stable under re-validation.
* `prerelease_filtered`: without `include_prereleases` no prerelease matches.
* `documented_canonical`: the documented input canonicalizes as documented.
* `rejected_syntax`: each unsupported form is refused with the stated
  reason.

Supporting lemmas:

* `totalComparator`: the comparator order is a total preorder.
* `totalConjunction`: the conjunction order is a total preorder.
* `map_fixed`: mapping a function that fixes every element changes nothing.
* `cmpComparator_eq`: well-formed comparators that compare equal are the same
  comparator.
* `sortUnique_all`: sorting a conjunction does not change which versions
  satisfy all of it.
* `parseComparator_wf`: a parsed comparator has a well-formed version.
* `parseComparators_wf`: parsing keeps one comparator per piece, each well
  formed.
* `parseConjunctions_wf`: parsing keeps one non-empty conjunction per piece,
  each well formed.
* `comparatorChar_facts`: a comparator character is not whitespace, a comma,
  or a bar.
* `ident_chars`: a well-formed identifier consists of identifier characters.
* `render_chars`: a rendered version consists of version characters.
* `render_head`: a rendered version starts with a digit.
* `stripOp_text`: the operator lexer recovers an operator written before a
  digit.
* `comparator_chars`: a rendered comparator consists of comparator
  characters.
* `parseComparator_text`: a rendered comparator parses back to itself.
* `comparator_text_clean`: a rendered comparator is unchanged by trimming,
  non-empty, and has no comma.
* `parseComparators_text`: rendered comparators parse back to the
  conjunction.
* `conjunction_chars`: a rendered conjunction consists of comparator
  characters and commas.
* `conjunction_text_clean`: a rendered conjunction is unchanged by trimming,
  non-empty, has no bar, and splits into its comparators.
* `parseConjunctions_text`: rendered conjunctions parse back to the
  requirement.
* `canonical_wf`: canonicalizing a well-formed requirement gives a
  well-formed requirement.
-/

namespace Hub.Retention.Requirement

open Semver

/-! ## Structure -/

/-- A comparator operator. -/
inductive Op where
  /-- Strictly older than. -/
  | lt
  /-- Older than or the same version as. -/
  | le
  /-- The same version as; build metadata on the candidate is ignored. -/
  | eq
  /-- Strictly newer than. -/
  | gt
  /-- Newer than or the same version as. -/
  | ge
  deriving DecidableEq, Repr

/-- The operator's spelling. -/
def Op.text : Op → Text
  | .lt => [60]
  | .le => [60, 61]
  | .eq => [61]
  | .gt => [62]
  | .ge => [62, 61]

/-- Whether the candidate's precedence relative to the required version
satisfies the operator. -/
def Op.holds : Op → Ordering → Bool
  | .lt, order => order == .lt
  | .le, order => order != .gt
  | .eq, order => order == .eq
  | .gt, order => order == .gt
  | .ge, order => order != .lt

/-- One operator and the version it compares against. -/
structure Comparator where
  /-- The operator. -/
  op : Op
  /-- The required version. -/
  version : Semver.Version
  deriving DecidableEq, Repr

/-- The comparator's canonical spelling. -/
def Comparator.text (c : Comparator) : Text :=
  c.op.text ++ Semver.render c.version

/-- Whether a candidate version satisfies the comparator. -/
def Comparator.matches (c : Comparator) (candidate : Semver.Version) : Bool :=
  c.op.holds (precedence candidate c.version)

/-- Comparators that must all hold. -/
abbrev Conjunction := List Comparator

/-- Conjunctions of which at least one must hold. -/
abbrev Requirement := List Conjunction

/-- A conjunction's canonical spelling: comparators joined by commas. -/
def conjunctionText (conjunction : Conjunction) : Text :=
  join [44] (conjunction.map Comparator.text)

/-- The requirement's spelling: conjunctions joined by `||`. Applied to a
canonical requirement this is the text stored in the selector digest. -/
def render (requirement : Requirement) : Text :=
  join [124, 124] (requirement.map conjunctionText)

/-- Whether a version satisfies some conjunction. -/
def satisfies (requirement : Requirement) (candidate : Semver.Version) : Bool :=
  requirement.any (fun conjunction => conjunction.all (·.matches candidate))

/-- Whether a candidate is selected: prereleases are filtered out first
unless they are included, then the comparators are evaluated. -/
def «matches» (requirement : Requirement) (candidate : Semver.Version) (includePrereleases : Bool) :
    Bool :=
  (includePrereleases || !candidate.isPrerelease) && satisfies requirement candidate

/-! ## Canonical form -/

/-- Orders comparators by operator bytes, then version bytes. -/
def cmpComparator (a b : Comparator) : Ordering :=
  (cmpList cmpNat a.op.text b.op.text).then
    (cmpList cmpNat (Semver.render a.version) (Semver.render b.version))

/-- Orders conjunctions by the bytes of their canonical spelling. -/
def cmpConjunction (a b : Conjunction) : Ordering :=
  cmpList cmpNat (conjunctionText a) (conjunctionText b)

/-- Canonicalizes a requirement: each conjunction sorted without duplicate
comparators, then the conjunctions sorted. -/
def canonical (requirement : Requirement) : Requirement :=
  sort cmpConjunction (requirement.map (sortUnique cmpComparator))

/-! ## Parsing -/

/-- Why a requirement text is refused. -/
inductive ParseError where
  /-- A whitespace character other than space or tab appears. -/
  | invalidWhitespace
  /-- Nothing remains after trimming. -/
  | emptyExpression
  /-- A `||` branch is empty. -/
  | emptyConjunction
  /-- A comma-separated comparator is empty. -/
  | emptyComparator
  /-- A comparator does not start with `>=`, `<=`, `=`, `>`, or `<`. -/
  | missingOperator
  /-- A space or tab follows the operator. -/
  | operatorWhitespace
  /-- The version carries build metadata. -/
  | buildMetadata
  /-- The version is not a complete canonical SemVer 2.0.0 version. -/
  | invalidVersion
  deriving DecidableEq, Repr

/-- Unicode whitespace: the characters that are refused unless they are a
space or a tab. -/
def isWhitespace (c : Nat) : Bool :=
  (decide (9 ≤ c) && decide (c ≤ 13)) || c == 32 || c == 133 || c == 160 || c == 5760
    || (decide (8192 ≤ c) && decide (c ≤ 8202)) || c == 8232 || c == 8233 || c == 8239
    || c == 8287 || c == 12288

/-- After `>` or `<`: an immediately following `=` makes the inclusive
operator. -/
def orEqual (strict inclusive : Op) : Text → Op × Text
  | [] => (strict, [])
  | c :: rest => if c = 61 then (inclusive, rest) else (strict, c :: rest)

/-- Reads the operator at the front of a comparator, longest match first. -/
def stripOp : Text → Option (Op × Text)
  | [] => none
  | c :: rest =>
    if c = 62 then some (orEqual .gt .ge rest)
    else if c = 60 then some (orEqual .lt .le rest)
    else if c = 61 then some (.eq, rest)
    else none

/-- Whether a text starts with a space or tab. -/
def startsWithOws : Text → Bool
  | [] => false
  | c :: _ => isOws c

/-- Parses one trimmed, non-empty comparator. -/
def parseComparator (raw : Text) : Except ParseError Comparator :=
  match stripOp raw with
  | none => .error .missingOperator
  | some (op, rest) =>
    if startsWithOws rest then .error .operatorWhitespace
    else if rest.contains 43 then .error .buildMetadata
    else
      match Semver.parse rest with
      | none => .error .invalidVersion
      | some version => .ok ⟨op, version⟩

/-- Parses the comma-separated pieces of one conjunction, in order. -/
def parseComparators : List Text → Except ParseError (List Comparator)
  | [] => .ok []
  | raw :: rest =>
    if (trim raw).isEmpty then .error .emptyComparator
    else
      match parseComparator (trim raw) with
      | .error reason => .error reason
      | .ok comparator =>
        match parseComparators rest with
        | .error reason => .error reason
        | .ok comparators => .ok (comparator :: comparators)

/-- Parses the `||`-separated pieces of a requirement, in order. -/
def parseConjunctions : List Text → Except ParseError (List Conjunction)
  | [] => .ok []
  | raw :: rest =>
    if (trim raw).isEmpty then .error .emptyConjunction
    else
      match parseComparators (splitOn 44 (trim raw)) with
      | .error reason => .error reason
      | .ok conjunction =>
        match parseConjunctions rest with
        | .error reason => .error reason
        | .ok conjunctions => .ok (conjunction :: conjunctions)

/-- Parses a requirement as typed, before canonicalization. -/
def parseRaw (expression : Text) : Except ParseError Requirement :=
  if expression.any (fun c => isWhitespace c && !isOws c) then .error .invalidWhitespace
  else if (trim expression).isEmpty then .error .emptyExpression
  else parseConjunctions (splitBars (trim expression))

/-- Parses and canonicalizes a requirement. -/
def parse (expression : Text) : Except ParseError Requirement :=
  match parseRaw expression with
  | .error reason => .error reason
  | .ok requirement => .ok (canonical requirement)

/-- A requirement as the parser produces it: at least one conjunction, each
with at least one comparator, and only well-formed versions. -/
def WF (requirement : Requirement) : Prop :=
  requirement ≠ [] ∧
    ∀ conjunction ∈ requirement,
      conjunction ≠ [] ∧ ∀ comparator ∈ conjunction, comparator.version.WF = true

/-! ## Canonicalization is sound -/

/-- The comparator order is a total preorder. -/
theorem totalComparator : TotalPreorder cmpComparator :=
  (totalNat.list.lexPair totalNat.list).pull
    (fun c : Comparator => (c.op.text, Semver.render c.version))

/-- The conjunction order is a total preorder. -/
theorem totalConjunction : TotalPreorder cmpConjunction :=
  totalNat.list.pull conjunctionText

/-- Mapping a function that fixes every element changes nothing. -/
theorem map_fixed {α : Type} {f : α → α} {values : List α} (fixed : ∀ x ∈ values, f x = x) :
    values.map f = values := by
  induction values with
  | nil => rfl
  | cons x xs ih =>
    simp only [List.map_cons, fixed x (by simp)]
    rw [ih (fun y member => fixed y (List.mem_cons_of_mem _ member))]

/-- Canonicalizing twice is canonicalizing once. -/
theorem canonical_idem (requirement : Requirement) :
    canonical (canonical requirement) = canonical requirement := by
  simp only [canonical]
  have fixed : (sort cmpConjunction (requirement.map (sortUnique cmpComparator))).map
      (sortUnique cmpComparator) =
      sort cmpConjunction (requirement.map (sortUnique cmpComparator)) := by
    apply map_fixed
    intro conjunction member
    obtain ⟨source, _, built⟩ := List.mem_map.mp ((mem_sort _ _).mp member)
    rw [← built]
    exact sortUnique_idem totalComparator source
  rw [fixed]
  exact sort_of_sorted (sort_sorted totalConjunction _)

/-- Well-formed comparators that compare equal are the same comparator. -/
theorem cmpComparator_eq {a b : Comparator} (ha : a.version.WF = true) (hb : b.version.WF = true)
    (tie : cmpComparator a b = .eq) : a = b := by
  simp only [cmpComparator, then_eq_eq] at tie
  have ops := strictNat.list.eq _ _ tie.1
  have versions := render_injective ha hb (strictNat.list.eq _ _ tie.2)
  obtain ⟨opA, versionA⟩ := a
  obtain ⟨opB, versionB⟩ := b
  simp only at ops versions
  rw [versions]
  cases opA <;> cases opB <;> simp_all [Op.text]

/-- Sorting a conjunction does not change which versions satisfy all of it. -/
theorem sortUnique_all {conjunction : Conjunction}
    (wf : ∀ comparator ∈ conjunction, comparator.version.WF = true) (candidate : Semver.Version) :
    (sortUnique cmpComparator conjunction).all (·.matches candidate) =
      conjunction.all (·.matches candidate) := by
  rw [Bool.eq_iff_iff, List.all_eq_true, List.all_eq_true]
  constructor
  · intro holds comparator member
    obtain ⟨kept, inside, tie⟩ := sortUnique_cover totalComparator comparator conjunction member
    have same := cmpComparator_eq (wf comparator member)
      (wf kept (sortUnique_sub kept conjunction inside)) tie
    rw [same]
    exact holds kept inside
  · intro holds comparator member
    exact holds comparator (sortUnique_sub comparator conjunction member)

/-- Canonicalizing never changes which versions satisfy the comparators. -/
theorem canonical_satisfies {requirement : Requirement}
    (wf : ∀ conjunction ∈ requirement, ∀ comparator ∈ conjunction, comparator.version.WF = true)
    (candidate : Semver.Version) :
    satisfies (canonical requirement) candidate = satisfies requirement candidate := by
  simp only [satisfies, canonical]
  rw [Bool.eq_iff_iff, List.any_eq_true, List.any_eq_true]
  constructor
  · rintro ⟨conjunction, member, holds⟩
    obtain ⟨source, listed, built⟩ := List.mem_map.mp ((mem_sort _ _).mp member)
    refine ⟨source, listed, ?_⟩
    rw [← built, sortUnique_all (wf source listed)] at holds
    exact holds
  · rintro ⟨conjunction, member, holds⟩
    refine ⟨sortUnique cmpComparator conjunction,
      (mem_sort _ _).mpr (List.mem_map.mpr ⟨conjunction, member, rfl⟩), ?_⟩
    rw [sortUnique_all (wf conjunction member)]
    exact holds

/-- Canonicalizing never changes which candidates are selected. -/
theorem canonical_matches {requirement : Requirement}
    (wf : ∀ conjunction ∈ requirement, ∀ comparator ∈ conjunction, comparator.version.WF = true)
    (candidate : Semver.Version) (includePrereleases : Bool) :
    «matches» (canonical requirement) candidate includePrereleases =
      «matches» requirement candidate includePrereleases := by
  simp only [«matches», canonical_satisfies wf]

/-- Without `include_prereleases` no prerelease is selected, whatever the
comparators say. -/
theorem prerelease_filtered (requirement : Requirement) {candidate : Semver.Version}
    (prerelease : candidate.isPrerelease = true) :
    «matches» requirement candidate false = false := by
  simp [«matches», prerelease]

/-! ## What the parser produces -/

/-- A parsed comparator has a well-formed version. -/
theorem parseComparator_wf {raw : Text} {comparator : Comparator}
    (parsed : parseComparator raw = .ok comparator) : comparator.version.WF = true := by
  simp only [parseComparator] at parsed
  split at parsed
  · simp at parsed
  · split at parsed
    · simp at parsed
    · split at parsed
      · simp at parsed
      · split at parsed
        · simp at parsed
        · rename_i found
          simp only [Except.ok.injEq] at parsed
          rw [← parsed]
          exact parse_wf found

/-- Parsing keeps one comparator per piece, each well formed. -/
theorem parseComparators_wf {raws : List Text} {comparators : List Comparator}
    (parsed : parseComparators raws = .ok comparators) :
    comparators.length = raws.length ∧
      ∀ comparator ∈ comparators, comparator.version.WF = true := by
  induction raws generalizing comparators with
  | nil =>
    simp only [parseComparators, Except.ok.injEq] at parsed
    rw [← parsed]; simp
  | cons raw rest ih =>
    simp only [parseComparators] at parsed
    split at parsed
    · simp at parsed
    · split at parsed
      · simp at parsed
      · rename_i first
        split at parsed
        · simp at parsed
        · rename_i others
          simp only [Except.ok.injEq] at parsed
          have tail := ih others
          rw [← parsed]
          refine ⟨by simp [tail.1], ?_⟩
          intro comparator member
          rcases List.mem_cons.mp member with same | member
          · rw [same]; exact parseComparator_wf first
          · exact tail.2 comparator member

/-- Parsing keeps one non-empty conjunction per piece, each well formed. -/
theorem parseConjunctions_wf {raws : List Text} {requirement : Requirement}
    (parsed : parseConjunctions raws = .ok requirement) :
    requirement.length = raws.length ∧
      ∀ conjunction ∈ requirement,
        conjunction ≠ [] ∧ ∀ comparator ∈ conjunction, comparator.version.WF = true := by
  induction raws generalizing requirement with
  | nil =>
    simp only [parseConjunctions, Except.ok.injEq] at parsed
    rw [← parsed]; simp
  | cons raw rest ih =>
    simp only [parseConjunctions] at parsed
    split at parsed
    · simp at parsed
    · split at parsed
      · simp at parsed
      · rename_i conjunction first
        split at parsed
        · simp at parsed
        · rename_i others
          simp only [Except.ok.injEq] at parsed
          have tail := ih others
          have head := parseComparators_wf first
          rw [← parsed]
          refine ⟨by simp [tail.1], ?_⟩
          intro found member
          rcases List.mem_cons.mp member with same | member
          · rw [same]
            refine ⟨?_, head.2⟩
            intro empty
            rw [empty] at head
            exact splitOn_ne_nil 44 (trim raw) (List.length_eq_zero_iff.mp head.1.symm)
          · exact tail.2 found member

/-- A parsed requirement has at least one conjunction, each with at least
one comparator, and only well-formed versions. -/
theorem parseRaw_wf {expression : Text} {requirement : Requirement}
    (parsed : parseRaw expression = .ok requirement) : WF requirement := by
  simp only [parseRaw] at parsed
  split at parsed
  · simp at parsed
  · split at parsed
    · simp at parsed
    · have facts := parseConjunctions_wf parsed
      refine ⟨?_, facts.2⟩
      intro empty
      rw [empty] at facts
      exact splitBars_ne_nil (trim expression) (List.length_eq_zero_iff.mp facts.1.symm)

/-- The stored requirement selects exactly the candidates the typed text
does. -/
theorem parse_matches {expression : Text} {raw : Requirement}
    (parsed : parseRaw expression = .ok raw) (candidate : Semver.Version)
    (includePrereleases : Bool) :
    parse expression = .ok (canonical raw) ∧
      «matches» (canonical raw) candidate includePrereleases =
        «matches» raw candidate includePrereleases := by
  refine ⟨by simp [parse, parsed], canonical_matches ?_ candidate includePrereleases⟩
  intro conjunction member
  exact ((parseRaw_wf parsed).2 conjunction member).2

/-! ## The canonical text parses to itself -/

/-- A character of a version: identifier characters and the dot. -/
def isVersionChar (c : Nat) : Bool :=
  isIdentChar c || c == 46

/-- A character of a comparator: version characters and `<`, `=`, `>`. -/
def isComparatorChar (c : Nat) : Bool :=
  isVersionChar c || c == 60 || c == 61 || c == 62

/-- A comparator character is not whitespace, a comma, or a bar. -/
theorem comparatorChar_facts {c : Nat} (inside : isComparatorChar c = true) :
    isOws c = false ∧ isWhitespace c = false ∧ c ≠ 44 ∧ c ≠ 124 := by
  simp only [isComparatorChar, isVersionChar, isIdentChar, isDigit, Bool.or_eq_true,
    Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at inside
  simp only [isOws, isWhitespace, Bool.or_eq_false_iff, Bool.and_eq_false_iff,
    decide_eq_false_iff_not, beq_eq_false_iff_ne]
  omega

/-- A well-formed identifier consists of identifier characters. -/
theorem ident_chars {ident : Ident} (wf : ident.WF = true) :
    ident.text.all isIdentChar = true := by
  cases ident with
  | num digits => exact (numeric_ident wf).2.1
  | alpha chars =>
    simp only [Ident.WF, Bool.and_eq_true] at wf
    exact wf.1.2

/-- A rendered version consists of version characters. -/
theorem render_chars {v : Semver.Version} (wf : v.WF = true) :
    ∀ c ∈ Semver.render v, isVersionChar c = true := by
  simp only [Version.WF, Bool.and_eq_true] at wf
  obtain ⟨⟨⟨hMajor, hMinor⟩, hPatch⟩, hPre⟩ := wf
  have digits : ∀ {text : Text}, isNumeric text = true → ∀ c ∈ text, isVersionChar c = true := by
    intro text numeric c member
    simp [isVersionChar, List.all_eq_true.mp (numeric_ident numeric).2.1 c member]
  intro c member
  simp only [Semver.render, List.mem_append, List.mem_cons] at member
  rcases member with inside | dot | inside | dot | inside | inside
  · exact digits hMajor c inside
  · rw [dot]; decide
  · exact digits hMinor c inside
  · rw [dot]; decide
  · exact digits hPatch c inside
  · cases shape : v.pre with
    | nil => rw [shape] at inside; simp [renderPre] at inside
    | cons ident rest =>
      rw [shape] at inside hPre
      simp only [renderPre, List.mem_cons] at inside
      rcases inside with hyphen | joined
      · rw [hyphen]; decide
      · rcases mem_join joined with dot | ⟨piece, listed, found⟩
        · simp only [List.mem_singleton] at dot
          rw [dot]; decide
        · obtain ⟨source, sourceListed, same⟩ := List.mem_map.mp listed
          rw [← same] at found
          have wfSource := List.all_eq_true.mp hPre source sourceListed
          simp [isVersionChar, List.all_eq_true.mp (ident_chars wfSource) c found]

/-- A rendered version starts with a digit. -/
theorem render_head {v : Semver.Version} (wf : v.WF = true) :
    ∃ digit tail, Semver.render v = digit :: tail ∧ isDigit digit = true := by
  simp only [Version.WF, Bool.and_eq_true] at wf
  have numeric := wf.1.1.1
  cases shape : v.major with
  | nil => rw [shape] at numeric; simp [isNumeric, noLeadingZero] at numeric
  | cons digit rest =>
    rw [shape] at numeric
    simp only [isNumeric, List.all_cons, Bool.and_eq_true] at numeric
    exact ⟨digit, rest ++ 46 :: (v.minor ++ 46 :: (v.patch ++ renderPre v.pre)),
      by simp [Semver.render, shape], numeric.1.1⟩

/-- The operator lexer recovers an operator written before a digit. -/
theorem stripOp_text (op : Op) {digit : Nat} (tail : Text) (differs : digit ≠ 61) :
    stripOp (op.text ++ digit :: tail) = some (op, digit :: tail) := by
  cases op <;> simp [Op.text, stripOp, orEqual, differs]

/-- A rendered comparator consists of comparator characters. -/
theorem comparator_chars {comparator : Comparator} (wf : comparator.version.WF = true) :
    ∀ c ∈ comparator.text, isComparatorChar c = true := by
  intro c member
  simp only [Comparator.text, List.mem_append] at member
  rcases member with inOp | inVersion
  · cases shape : comparator.op <;> rw [shape] at inOp <;>
      simp only [Op.text, List.mem_cons, List.not_mem_nil, or_false] at inOp <;>
      first
        | (rw [inOp]; decide)
        | (rcases inOp with same | same <;> rw [same] <;> decide)
  · simp [isComparatorChar, render_chars wf c inVersion]

/-- A rendered comparator parses back to itself. -/
theorem parseComparator_text {comparator : Comparator} (wf : comparator.version.WF = true) :
    parseComparator comparator.text = .ok comparator := by
  obtain ⟨digit, tail, shape, isDigit⟩ := render_head wf
  have differs : digit ≠ 61 := by
    simp only [Semver.isDigit, Bool.and_eq_true, decide_eq_true_eq] at isDigit
    omega
  have noOws : startsWithOws (digit :: tail) = false := by
    simp only [Semver.isDigit, Bool.and_eq_true, decide_eq_true_eq] at isDigit
    simp only [startsWithOws, isOws, Bool.or_eq_false_iff, beq_eq_false_iff_ne]
    omega
  have noBuild : (digit :: tail).contains 43 = false := by
    rw [← shape, Bool.eq_false_iff]
    intro inside
    have member : 43 ∈ Semver.render comparator.version := by simpa using inside
    have versionChar := render_chars wf 43 member
    exact absurd versionChar (by decide)
  have reparsed : Semver.parse (digit :: tail) = some comparator.version := by
    rw [← shape]; exact render_parse wf
  simp only [parseComparator, Comparator.text, shape, stripOp_text _ tail differs, noOws, noBuild,
    reparsed]
  rfl

/-- A rendered comparator is unchanged by trimming, non-empty, and has no
comma. -/
theorem comparator_text_clean {comparator : Comparator} (wf : comparator.version.WF = true) :
    trim comparator.text = comparator.text ∧ comparator.text ≠ [] ∧ 44 ∉ comparator.text := by
  have chars := comparator_chars wf
  refine ⟨trim_clean (fun c member => (comparatorChar_facts (chars c member)).1), ?_, ?_⟩
  · cases shape : comparator.op <;> simp [Comparator.text, Op.text, shape]
  · intro member
    exact (comparatorChar_facts (chars 44 member)).2.2.1 rfl

/-- Rendered comparators parse back to the conjunction. -/
theorem parseComparators_text {conjunction : Conjunction}
    (wf : ∀ comparator ∈ conjunction, comparator.version.WF = true) :
    parseComparators (conjunction.map Comparator.text) = .ok conjunction := by
  induction conjunction with
  | nil => rfl
  | cons comparator rest ih =>
    have clean := comparator_text_clean (wf comparator (by simp))
    have nonEmpty : comparator.text.isEmpty = false := by
      simpa [List.isEmpty_iff] using clean.2.1
    simp only [List.map_cons, parseComparators, clean.1, nonEmpty,
      parseComparator_text (wf comparator (by simp)),
      ih (fun other member => wf other (List.mem_cons_of_mem _ member))]
    rfl

/-- A rendered conjunction consists of comparator characters and commas. -/
theorem conjunction_chars {conjunction : Conjunction}
    (wf : ∀ comparator ∈ conjunction, comparator.version.WF = true) :
    ∀ c ∈ conjunctionText conjunction, isComparatorChar c = true ∨ c = 44 := by
  intro c member
  rcases mem_join member with comma | ⟨piece, listed, found⟩
  · exact .inr (by simpa using comma)
  · obtain ⟨comparator, inside, same⟩ := List.mem_map.mp listed
    rw [← same] at found
    exact .inl (comparator_chars (wf comparator inside) c found)

/-- A rendered conjunction is unchanged by trimming, non-empty, has no bar, and
splits into its comparators. -/
theorem conjunction_text_clean {conjunction : Conjunction} (some : conjunction ≠ [])
    (wf : ∀ comparator ∈ conjunction, comparator.version.WF = true) :
    trim (conjunctionText conjunction) = conjunctionText conjunction ∧
      conjunctionText conjunction ≠ [] ∧ 124 ∉ conjunctionText conjunction ∧
      splitOn 44 (conjunctionText conjunction) = conjunction.map Comparator.text := by
  have chars := conjunction_chars wf
  refine ⟨?_, ?_, ?_, ?_⟩
  · apply trim_clean
    intro c member
    rcases chars c member with inside | comma
    · exact (comparatorChar_facts inside).1
    · rw [comma]; decide
  · cases conjunction with
    | nil => exact absurd rfl some
    | cons comparator rest =>
      exact join_ne_nil _ _ (comparator_text_clean (wf comparator (by simp))).2.1
  · intro member
    rcases chars 124 member with inside | comma
    · exact (comparatorChar_facts inside).2.2.2 rfl
    · exact absurd comma (by decide)
  · apply splitOn_join 44
    · cases conjunction with
      | nil => exact absurd rfl some
      | cons _ _ => simp
    · intro piece listed
      obtain ⟨comparator, inside, same⟩ := List.mem_map.mp listed
      rw [← same]
      exact (comparator_text_clean (wf comparator inside)).2.2

/-- Rendered conjunctions parse back to the requirement. -/
theorem parseConjunctions_text {requirement : Requirement}
    (wf : ∀ conjunction ∈ requirement,
      conjunction ≠ [] ∧ ∀ comparator ∈ conjunction, comparator.version.WF = true) :
    parseConjunctions (requirement.map conjunctionText) = .ok requirement := by
  induction requirement with
  | nil => rfl
  | cons conjunction rest ih =>
    have head := wf conjunction (by simp)
    have clean := conjunction_text_clean head.1 head.2
    have nonEmpty : (conjunctionText conjunction).isEmpty = false := by
      simpa [List.isEmpty_iff] using clean.2.1
    simp only [List.map_cons, parseConjunctions, clean.1, nonEmpty, clean.2.2.2,
      parseComparators_text head.2,
      ih (fun other member => wf other (List.mem_cons_of_mem _ member))]
    rfl

/-- The spelling of a well-formed requirement parses to the same structure,
comparator for comparator. -/
theorem parseRaw_render {requirement : Requirement} (wf : WF requirement) :
    parseRaw (render requirement) = .ok requirement := by
  have chars : ∀ c ∈ render requirement, isOws c = false ∧ isWhitespace c = false := by
    intro c member
    rcases mem_join member with bar | ⟨piece, listed, found⟩
    · have same : c = 124 := by simpa using bar
      rw [same]; decide
    · obtain ⟨conjunction, inside, same⟩ := List.mem_map.mp listed
      rw [← same] at found
      rcases conjunction_chars (wf.2 conjunction inside).2 c found with comparatorChar | comma
      · exact ⟨(comparatorChar_facts comparatorChar).1, (comparatorChar_facts comparatorChar).2.1⟩
      · rw [comma]; decide
  have noBad : (render requirement).any (fun c => isWhitespace c && !isOws c) = false := by
    rw [List.any_eq_false]
    intro c member
    simp [(chars c member).2]
  have trimmed : trim (render requirement) = render requirement :=
    trim_clean (fun c member => (chars c member).1)
  have nonEmpty : (render requirement).isEmpty = false := by
    cases shape : requirement with
    | nil => exact absurd shape wf.1
    | cons conjunction rest =>
      have head := wf.2 conjunction (by simp [shape])
      have some := join_ne_nil [124, 124] (rest.map conjunctionText)
        (conjunction_text_clean head.1 head.2).2.1
      simpa [render, List.isEmpty_iff] using some
  have pieces : splitBars (render requirement) = requirement.map conjunctionText := by
    apply splitBars_join
    · intro empty
      exact wf.1 (List.map_eq_nil_iff.mp empty)
    · intro piece listed
      obtain ⟨conjunction, inside, same⟩ := List.mem_map.mp listed
      rw [← same]
      have head := wf.2 conjunction inside
      exact (conjunction_text_clean head.1 head.2).2.2.1
  simp only [parseRaw, noBad, trimmed, nonEmpty, pieces, parseConjunctions_text wf.2]
  rfl

/-- Canonicalizing a well-formed requirement gives a well-formed requirement.
-/
theorem canonical_wf {requirement : Requirement} (wf : WF requirement) :
    WF (canonical requirement) := by
  constructor
  · intro empty
    cases shape : requirement with
    | nil => exact absurd shape wf.1
    | cons conjunction rest =>
      have member : sortUnique cmpComparator conjunction ∈ canonical requirement := by
        simp only [canonical]
        exact (mem_sort _ _).mpr (List.mem_map.mpr ⟨conjunction, by simp [shape], rfl⟩)
      rw [empty] at member
      simp at member
  · intro conjunction member
    obtain ⟨source, listed, built⟩ := List.mem_map.mp ((mem_sort _ _).mp member)
    have facts := wf.2 source listed
    rw [← built]
    constructor
    · intro empty
      cases shape : source with
      | nil => exact absurd shape facts.1
      | cons comparator rest =>
        obtain ⟨kept, inside, _⟩ :=
          sortUnique_cover totalComparator comparator source (by simp [shape])
        rw [empty] at inside
        simp at inside
    · intro comparator inside
      exact facts.2 comparator (sortUnique_sub comparator source inside)

/-- The canonical text of a parsed requirement parses to the same
requirement: re-validating a stored expression never changes it or its
digest. -/
theorem parse_render {expression : Text} {requirement : Requirement}
    (parsed : parse expression = .ok requirement) :
    parse (render requirement) = .ok requirement := by
  simp only [parse] at parsed
  split at parsed
  · simp at parsed
  · rename_i raw found
    simp only [Except.ok.injEq] at parsed
    have wf := canonical_wf (parseRaw_wf found)
    rw [← parsed]
    simp [parse, parseRaw_render wf, canonical_idem]

/-! ## Documented vectors -/

/-- The canonical text of an expression, if it parses. -/
def canonicalText (expression : Text) : Option Text :=
  match parse expression with
  | .ok requirement => some (render requirement)
  | .error _ => none

/-- Why an expression is refused, if it is. -/
def refusal (expression : Text) : Option ParseError :=
  match parse expression with
  | .ok _ => none
  | .error reason => some reason

/-- The documented input canonicalizes to the documented text. -/
theorem documented_canonical :
    canonicalText (text "  >=2.0.0, <3.0.0,>=2.0.0 || =1.5.0\t") =
      some (text "<3.0.0,>=2.0.0||=1.5.0") := by
  decide

/-- Each unsupported or malformed form is refused, with its reason: caret,
tilde, wildcard, partial version, implicit equality, hyphen range, a space
between comparators, a space after the operator, build metadata, a newline,
and the three empty forms. -/
theorem rejected_syntax :
    [text "^1.2.3", text "~1.2.3", text "*", text ">=1.2", text "1.2.3",
      text "1.2.3 - 2.0.0", text ">=1.0.0 <2.0.0", text ">= 1.0.0", text ">=1.0.0+build",
      text ">=1.0.0\n", text " \t", text ">=1.0.0||", text ">=1.0.0,,<2.0.0"].map refusal =
    [some .missingOperator, some .missingOperator, some .missingOperator, some .invalidVersion,
      some .missingOperator, some .missingOperator, some .invalidVersion,
      some .operatorWhitespace, some .buildMetadata, some .invalidWhitespace,
      some .emptyExpression, some .emptyConjunction, some .emptyComparator] := by
  decide

end Hub.Retention.Requirement
