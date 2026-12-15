import Terrane.Base

/-!
# Ref-name patterns

A grant and a `ref` caveat name refs by pattern. A pattern is a list of
components, each a literal name or `*` (exactly one component of any value),
optionally followed by `**` (any number of further components, none
included). `**` is not a component: it is a flag on the pattern (`rest`), so
it cannot occur anywhere but at the end. There is no matching inside a
component: `pr-*` is the literal name `pr-*`.

The matcher is one pass over the pattern and the name together. It is total
and has no backtracking.

In text a pattern is its components joined by `/`, with `**` last when the
flag is set: `heads/main`, `heads/pr/*`, `heads/**`, `**`. A literal
component is a valid entry name other than `*` and `**`, so the text of a
pattern determines the pattern and the pattern determines its text
(`parse_render`, `render_parse`). Human-facing configuration and CLI surfaces
carry patterns in this text; wire tokens (`Format.Token`) encode patterns
structurally as CBOR arrays of segments plus the `rest` flag.

An implementer must: reject pattern text that `Pattern.parse` rejects (an
empty component, an invalid name, `**` anywhere but last); match by
`Pattern.covers` and by nothing looser.

Theorems:

* `exact_covers`: an exact pattern covers its own name only.
* `everything_covers`: `**` covers every name.
* `covers_subtree`: a pattern ending in `**` covers everything under a name
  it covers.
* `components_join`, `join_components`: splitting on `/` and joining are
  inverse.
* `parse_render`: a well-formed pattern is recovered from its text.
* `render_parse`: text that parses renders back to itself, and what it
  parses to is well formed.
* `parse_doubleStar_final`: text with `**` anywhere but last does not parse.
-/

namespace Terrane.Authz

/-- One component of a pattern. -/
inductive Segment where
  /-- Exactly this component. -/
  | literal (name : Bytes)
  /-- Any one component, written `*`. -/
  | any
  deriving DecidableEq, Repr

/-- A ref-name pattern. -/
structure Pattern where
  /-- The leading components, matched one for one. -/
  segments : List Segment
  /-- Whether the pattern ends in `**` and so covers every name that
  continues past `segments`. -/
  rest : Bool
  deriving DecidableEq, Repr

/-- Whether a segment accepts a component. -/
def Segment.admits : Segment → Bytes → Bool
  | .literal name, component => decide (component = name)
  | .any, _ => true

/-- Whether segments, followed by `**` when `rest` is set, cover a name. -/
def coversFrom (rest : Bool) : List Segment → Path → Bool
  | [], name => rest || name.isEmpty
  | _ :: _, [] => false
  | segment :: segments, component :: name =>
    segment.admits component && coversFrom rest segments name

/-- Whether a pattern covers a ref name. The matcher is total: every pattern
and every name give an answer. -/
def Pattern.covers (pattern : Pattern) (name : Path) : Bool :=
  coversFrom pattern.rest pattern.segments name

/-- The pattern that covers one name. -/
def Pattern.exact (name : Path) : Pattern :=
  ⟨name.map .literal, false⟩

/-- The pattern `**`, which covers every name. -/
def Pattern.everything : Pattern := ⟨[], true⟩

/-- An exact pattern covers its own name and no other. -/
theorem exact_covers (name other : Path) :
    (Pattern.exact name).covers other = decide (other = name) := by
  simp only [Pattern.exact, Pattern.covers]
  induction name generalizing other with
  | nil => cases other <;> simp [coversFrom]
  | cons head tail ih => cases other <;> simp [coversFrom, Segment.admits, ih]

/-- `**` covers every name. -/
theorem everything_covers (name : Path) : Pattern.everything.covers name = true := rfl

/-- A pattern ending in `**` that covers a name covers everything under it. -/
theorem covers_subtree {pattern : Pattern} (isOpen : pattern.rest = true) {name : Path}
    (covered : pattern.covers name = true) (more : Path) :
    pattern.covers (name ++ more) = true := by
  obtain ⟨segments, rest⟩ := pattern
  simp only [Pattern.covers] at isOpen covered ⊢
  subst isOpen
  induction segments generalizing name with
  | nil => simp [coversFrom]
  | cons segment segments ih =>
    cases name with
    | nil => simp [coversFrom] at covered
    | cons component name =>
      simp only [coversFrom, Bool.and_eq_true, List.cons_append] at covered ⊢
      exact ⟨covered.1, ih covered.2⟩

/-! ## Text -/

/-- The components of a `/`-separated text. There is always at least one,
and a component is empty where two separators meet or the text is empty. -/
def components : Bytes → List Bytes
  | [] => [[]]
  | byte :: rest =>
    if byte = 0x2F then [] :: components rest
    else
      match components rest with
      | [] => [[byte]]
      | head :: tail => (byte :: head) :: tail

/-- Components joined by `/`. -/
def joinComponents : List Bytes → Bytes
  | [] => []
  | [component] => component
  | component :: more => component ++ 0x2F :: joinComponents more

/-- One component of a pattern's text: `*`, or a valid name taken literally.
`**` is not a segment. -/
def parseSegment (component : Bytes) : Option Segment :=
  if component = [0x2A] then some .any
  else if component = [0x2A, 0x2A] then none
  else if validName component then some (.literal component)
  else none

/-- A pattern from its components. `**` is accepted in the final position
only. -/
def parseSegments : List Bytes → Option Pattern
  | [] => none
  | [component] =>
    if component = [0x2A, 0x2A] then some ⟨[], true⟩
    else (parseSegment component).map fun segment => ⟨[segment], false⟩
  | component :: more =>
    match parseSegment component, parseSegments more with
    | some segment, some pattern => some { pattern with segments := segment :: pattern.segments }
    | _, _ => none

/-- A pattern from its text, such as `heads/pr/*` or `heads/**`, or `none`
when the text is not a pattern. -/
def Pattern.parse (text : Bytes) : Option Pattern :=
  parseSegments (components text)

/-- The text of a segment. -/
def Segment.render : Segment → Bytes
  | .literal name => name
  | .any => [0x2A]

/-- The components of a pattern's text: its segments, then `**` when the
pattern is open. -/
def Pattern.texts (pattern : Pattern) : List Bytes :=
  pattern.segments.map Segment.render ++ if pattern.rest then [[0x2A, 0x2A]] else []

/-- The text of a pattern. -/
def Pattern.render (pattern : Pattern) : Bytes :=
  joinComponents pattern.texts

/-- A segment that text can express: `*`, or a literal that is a valid name
and is neither `*` nor `**`. -/
def Segment.wellFormed : Segment → Bool
  | .any => true
  | .literal name => validName name && decide (name ≠ [0x2A]) && decide (name ≠ [0x2A, 0x2A])

/-- A pattern that text can express: every segment is well formed, and the
pattern is not the empty list of segments with no `**`, which would cover
only the empty name. -/
def Pattern.wellFormed (pattern : Pattern) : Bool :=
  pattern.segments.all Segment.wellFormed && (pattern.rest || !pattern.segments.isEmpty)

/-- A text always has at least one component. -/
theorem components_ne_nil (text : Bytes) : components text ≠ [] := by
  cases text with
  | nil => simp [components]
  | cons byte rest =>
    simp only [components]
    split
    · simp
    · split <;> simp

/-- A text without a separator is one component. -/
theorem components_single {component : Bytes} (plain : (0x2F : UInt8) ∉ component) :
    components component = [component] := by
  induction component with
  | nil => rfl
  | cons byte rest ih =>
    have notSlash : byte ≠ 0x2F := fun same => plain (by simp [same])
    simp [components, notSlash, ih fun mem => plain (List.mem_cons_of_mem _ mem)]

/-- A separator after a component without one ends that component. -/
theorem components_append {component : Bytes} (plain : (0x2F : UInt8) ∉ component)
    (rest : Bytes) : components (component ++ 0x2F :: rest) = component :: components rest := by
  induction component with
  | nil => simp [components]
  | cons byte more ih =>
    have notSlash : byte ≠ 0x2F := fun same => plain (by simp [same])
    simp [components, notSlash, ih fun mem => plain (List.mem_cons_of_mem _ mem)]

/-- Splitting the join of separator-free components gives them back. -/
theorem components_join {parts : List Bytes} (nonempty : parts ≠ [])
    (plain : ∀ part, part ∈ parts → (0x2F : UInt8) ∉ part) :
    components (joinComponents parts) = parts := by
  induction parts with
  | nil => exact absurd rfl nonempty
  | cons part more ih =>
    cases more with
    | nil => simpa [joinComponents] using components_single (plain part (by simp))
    | cons next more =>
      have tail := ih (by simp) fun p mem => plain p (List.mem_cons_of_mem _ mem)
      simp only [joinComponents]
      rw [components_append (plain part (by simp)), tail]

/-- Joining the components of a text gives the text back. -/
theorem join_components (text : Bytes) : joinComponents (components text) = text := by
  induction text with
  | nil => rfl
  | cons byte rest ih =>
    cases split : components rest with
    | nil => exact absurd split (components_ne_nil rest)
    | cons head tail =>
      rw [split] at ih
      by_cases isSlash : byte = 0x2F
      · simp [components, isSlash, split, joinComponents, ih]
      · cases tail with
        | nil =>
          simp only [joinComponents] at ih
          simp [components, isSlash, split, joinComponents, ih]
        | cons next tail =>
          simp only [joinComponents] at ih
          simp [components, isSlash, split, joinComponents, ih]

/-- A valid name has no separator. -/
theorem validName_plain {name : Bytes} (valid : validName name = true) :
    (0x2F : UInt8) ∉ name := by
  simp only [validName, Bool.and_eq_true, Bool.not_eq_true', List.contains_eq_mem,
    decide_eq_false_iff_not] at valid
  exact valid.1.1.1.2

/-- What a parsed segment is: its text is the component, it is well formed,
and the component is not `**`. -/
theorem parseSegment_some {component : Bytes} {segment : Segment}
    (parsed : parseSegment component = some segment) :
    segment.render = component ∧ segment.wellFormed = true ∧ component ≠ [0x2A, 0x2A] := by
  unfold parseSegment at parsed
  split at parsed
  · next isStar =>
    cases parsed
    simp [Segment.render, Segment.wellFormed, isStar]
  · split at parsed
    · cases parsed
    · next notStar notDouble =>
      split at parsed
      · next valid =>
        cases parsed
        simp [Segment.render, Segment.wellFormed, valid, notStar, notDouble]
      · cases parsed

/-- A well-formed segment is recovered from its text. -/
theorem parseSegment_render {segment : Segment} (formed : segment.wellFormed = true) :
    parseSegment segment.render = some segment := by
  cases segment with
  | any => simp [parseSegment, Segment.render]
  | literal name =>
    simp only [Segment.wellFormed, Bool.and_eq_true, decide_eq_true_eq] at formed
    simp [parseSegment, Segment.render, formed.1.1, formed.1.2, formed.2]

/-- What parsed components are: the pattern's own components, and the
pattern is well formed. -/
theorem parseSegments_some {parts : List Bytes} {pattern : Pattern}
    (parsed : parseSegments parts = some pattern) :
    pattern.texts = parts ∧ pattern.wellFormed = true := by
  induction parts generalizing pattern with
  | nil => simp [parseSegments] at parsed
  | cons part more ih =>
    cases more with
    | nil =>
      simp only [parseSegments] at parsed
      split at parsed
      · next isDouble =>
        cases parsed
        simp [Pattern.texts, Pattern.wellFormed, isDouble]
      · cases one : parseSegment part with
        | none => simp [one] at parsed
        | some segment =>
          simp only [one, Option.map_some, Option.some.injEq] at parsed
          subst parsed
          obtain ⟨text, formed, -⟩ := parseSegment_some one
          simp [Pattern.texts, Pattern.wellFormed, text, formed]
    | cons next more =>
      simp only [parseSegments] at parsed
      cases one : parseSegment part with
      | none => simp [one] at parsed
      | some segment =>
        cases others : parseSegments (next :: more) with
        | none => simp [one, others] at parsed
        | some tail =>
          simp only [one, others, Option.some.injEq] at parsed
          subst parsed
          obtain ⟨text, formed, -⟩ := parseSegment_some one
          obtain ⟨tailTexts, tailFormed⟩ := ih others
          simp only [Pattern.texts, Pattern.wellFormed, Bool.and_eq_true] at tailTexts tailFormed ⊢
          simp [text, formed, tailTexts, tailFormed.1]

/-- A well-formed pattern is recovered from its components. -/
theorem parseSegments_texts {pattern : Pattern} (formed : pattern.wellFormed = true) :
    parseSegments pattern.texts = some pattern := by
  obtain ⟨segments, rest⟩ := pattern
  induction segments with
  | nil =>
    have isOpen : rest = true := by simpa [Pattern.wellFormed] using formed
    simp [Pattern.texts, isOpen, parseSegments]
  | cons segment segments ih =>
    simp only [Pattern.wellFormed, List.all_cons, Bool.and_eq_true] at formed
    have head := parseSegment_render formed.1.1
    have notDouble := (parseSegment_some head).2.2
    cases tail : Pattern.texts ⟨segments, rest⟩ with
    | nil =>
      -- No further component: the pattern is this one segment, with no `**`.
      have ⟨noSegments, closed⟩ : segments = [] ∧ rest = false := by
        cases segments <;> cases rest <;> simp [Pattern.texts] at tail ⊢
      subst noSegments closed
      simp [Pattern.texts, parseSegments, notDouble, head]
    | cons next more =>
      have tailFormed : Pattern.wellFormed ⟨segments, rest⟩ = true := by
        cases segments <;> cases rest <;>
          simp_all [Pattern.texts, Pattern.wellFormed]
      have parsedTail := ih tailFormed
      rw [tail] at parsedTail
      have whole : Pattern.texts ⟨segment :: segments, rest⟩ = segment.render :: next :: more := by
        simpa [Pattern.texts] using tail
      rw [whole]
      simp [parseSegments, head, parsedTail]

/-- A well-formed pattern is recovered from its text. -/
theorem parse_render {pattern : Pattern} (formed : pattern.wellFormed = true) :
    Pattern.parse pattern.render = some pattern := by
  have parsed := parseSegments_texts formed
  have nonempty : pattern.texts ≠ [] := by
    intro empty
    simp [empty, parseSegments] at parsed
  have plain : ∀ part, part ∈ pattern.texts → (0x2F : UInt8) ∉ part := by
    intro part mem
    simp only [Pattern.wellFormed, Bool.and_eq_true, List.all_eq_true] at formed
    simp only [Pattern.texts, List.mem_append, List.mem_map] at mem
    rcases mem with ⟨segment, isSegment, rfl⟩ | final
    · cases segment with
      | any => simp [Segment.render]
      | literal name =>
        have ok := formed.1 _ isSegment
        simp only [Segment.wellFormed, Bool.and_eq_true] at ok
        exact validName_plain ok.1.1
    · split at final <;> simp at final
      subst final
      simp
  rw [Pattern.parse, Pattern.render, components_join nonempty plain, parsed]

/-- Text that parses is the text of the pattern it parses to, and that
pattern is well formed. So a pattern has exactly one text. -/
theorem render_parse {text : Bytes} {pattern : Pattern}
    (parsed : Pattern.parse text = some pattern) :
    pattern.render = text ∧ pattern.wellFormed = true := by
  obtain ⟨texts, formed⟩ := parseSegments_some parsed
  exact ⟨by rw [Pattern.render, texts, join_components], formed⟩

/-- `**` is only ever final: text with a `**` component followed by anything
does not parse. -/
theorem parse_doubleStar_final {text : Bytes} {pattern : Pattern}
    (parsed : Pattern.parse text = some pattern) {before after : List Bytes}
    (split : components text = before ++ [0x2A, 0x2A] :: after) : after = [] := by
  unfold Pattern.parse at parsed
  generalize components text = parts at parsed split
  induction parts generalizing pattern before with
  | nil => simp [parseSegments] at parsed
  | cons part more ih =>
    cases more with
    | nil =>
      cases before with
      | nil => exact (List.cons.inj split).2.symm
      | cons _ before => cases before <;> simp at split
    | cons next more =>
      simp only [parseSegments] at parsed
      cases one : parseSegment part with
      | none => simp [one] at parsed
      | some segment =>
        cases others : parseSegments (next :: more) with
        | none => simp [one, others] at parsed
        | some tail =>
          cases before with
          | nil =>
            obtain ⟨isDouble, -⟩ := List.cons.inj split
            exact absurd isDouble (parseSegment_some one).2.2
          | cons _ before =>
            obtain ⟨-, deeper⟩ := List.cons.inj split
            exact ih others deeper

end Terrane.Authz
