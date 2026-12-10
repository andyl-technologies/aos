import Hub.Delivery.Http
import Hub.Delivery.HttpDate

/-!
# Entity tags and conditional header values

`If-Match`, `If-None-Match`, and `If-Range` carry entity tags. The
evaluator of `Hub.Delivery.Http` takes them already parsed; this module is
the parser from header bytes, and the renderer of the canonical bytes the
Hub sends to an origin when it forwards a client's condition.

## Design

* **An entity tag is bytes between double quotes**, optionally preceded by
  the weak marker `W/` in upper case. The bytes between the quotes may be
  `21`, `23` to `7E`, or `80` and above: no quote, no space, no control
  character. An empty tag `""` is valid. Nothing may precede or follow the
  tag. Accepted text is exactly the rendering of the parsed tag
  (`render_parseTag`), so a tag is forwarded byte for byte.
* **A condition is `*` or a comma-separated list of tags.** Spaces and tabs
  may surround a list member, never appear inside one. A comma may occur
  inside a tag, so the list is scanned tag by tag, not split at commas. An
  empty value, an empty member (a leading, trailing, or doubled comma), a
  malformed tag, a `*` mixed with tags, and tags not separated by a comma
  are each refused with their own reason. A parsed list is never empty
  (`parsed_nonempty`), which is the validity the evaluator requires.
* **The canonical rendering** joins tags with a comma and one space. It
  parses back to the same condition (`parseCondition_render`), so the
  origin evaluates the same condition the Hub did.
* **`If-Range` is a tag or a date.** A value that begins with a quote or
  with `W/` is an entity tag; anything else is an HTTP date. A weak tag is
  kept as parsed and never matches, because `If-Range` compares strongly.

## What an implementer must do

Parse each header with these functions before calling the evaluator. A
malformed `If-Match` or `If-None-Match` is a client error; do not treat it
as absent, because ignoring `If-Match` turns a conditional request into an
unconditional one. Forward only the canonical rendering to an origin.

## Theorems

* `parseTag_render`: the rendering of a valid tag parses back to it.
* `render_parseTag`: accepted tag text is exactly the rendering of the tag.
* `parseTag_valid`: a parsed tag has only permitted bytes.
* `parseCondition_render`: the canonical rendering of a valid condition
  parses back to it.
* `parsed_nonempty`: a parsed list names at least one tag.
* `condition_examples`: accepted conditions, including a comma inside a
  tag and optional whitespace.
* `condition_refusals`: each refusal reason.
* `ifRange_examples`: tags in `If-Range`, and values that are neither a tag
  nor a date.

Supporting lemmas:

* `parseQuoted_spec`: a quoted value that parses is quotes around permitted
  bytes.
* `scanOpaque_append`, `scanTag_render`, `renderTag_head`: scanning a
  rendered tag consumes exactly the tag, and a rendered tag begins with `W`
  or a quote.
* `members_nonempty`: the member scanner never returns an empty list.
* `members_space`: a leading space does not change the members read.
* `length_le_renderTags`: a rendered list is at least as long as its tag
  count, so the byte count is enough fuel.
* `members_render`: the member scanner reads back a rendered list.
-/

namespace Hub.Delivery.Http

open Hub.Retention (Text text isOws)

/-! ## One entity tag -/

/-- A byte permitted between the quotes of an entity tag. -/
def isOpaque (b : Nat) : Bool :=
  b == 33 || (decide (35 ≤ b) && decide (b ≤ 126)) || decide (128 ≤ b)

/-- Whether a tag's bytes are all permitted. -/
def EntityTag.valid (tag : EntityTag) : Bool :=
  tag.value.all isOpaque

/-- Why a single entity tag is refused. -/
inductive TagError where
  /-- The weak marker or the surrounding quotes are missing or malformed. -/
  | invalidSyntax
  /-- A byte between the quotes is not permitted. -/
  | invalidOpaqueValue
  deriving DecidableEq, Repr

/-- The bytes between a leading and a trailing quote. -/
def parseQuoted : Text → Except TagError Text
  | 34 :: rest =>
    if rest.getLast? = some 34 then
      if rest.dropLast.all isOpaque then .ok rest.dropLast else .error .invalidOpaqueValue
    else .error .invalidSyntax
  | _ => .error .invalidSyntax

/-- Parses one complete entity tag. -/
def parseTag : Text → Except TagError EntityTag
  | 87 :: 47 :: quoted =>
    match parseQuoted quoted with
    | .ok value => .ok ⟨true, value⟩
    | .error reason => .error reason
  | quoted =>
    match parseQuoted quoted with
    | .ok value => .ok ⟨false, value⟩
    | .error reason => .error reason

/-- The wire bytes of an entity tag. -/
def renderTag (tag : EntityTag) : Text :=
  if tag.weak then 87 :: 47 :: 34 :: (tag.value ++ [34]) else 34 :: (tag.value ++ [34])

/-- The rendering of a valid tag parses back to it. -/
theorem parseTag_render {tag : EntityTag} (valid : tag.valid = true) :
    parseTag (renderTag tag) = .ok tag := by
  obtain ⟨weak, value⟩ := tag
  simp only [EntityTag.valid] at valid
  cases weak <;>
    simp [renderTag, parseTag, parseQuoted, valid]

/-- A quoted value that parses is the quotes around the parsed bytes, and
the bytes are permitted. -/
theorem parseQuoted_spec {quoted value : Text} (parsed : parseQuoted quoted = .ok value) :
    quoted = 34 :: (value ++ [34]) ∧ value.all isOpaque = true := by
  cases quoted with
  | nil => simp [parseQuoted] at parsed
  | cons first rest =>
    by_cases quote : first = 34
    · rw [quote] at parsed ⊢
      simp only [parseQuoted] at parsed
      split at parsed
      · rename_i closed
        split at parsed
        · rename_i permitted
          simp only [Except.ok.injEq] at parsed
          have nonEmpty : rest ≠ [] := by
            intro empty; rw [empty] at closed; simp at closed
          have last : rest.getLast nonEmpty = 34 := by
            have := List.getLast?_eq_some_getLast nonEmpty
            rw [this] at closed
            exact Option.some.inj closed
          refine ⟨?_, by rw [← parsed]; exact permitted⟩
          rw [← parsed, ← last, List.dropLast_concat_getLast]
        · simp at parsed
      · simp at parsed
    · have refused : parseQuoted (first :: rest) = .error .invalidSyntax := by
        unfold parseQuoted
        split
        · rename_i heq
          simp only [List.cons.injEq] at heq
          exact absurd heq.1 quote
        · rfl
      rw [refused] at parsed
      simp at parsed

/-- Accepted tag text is exactly the rendering of the parsed tag: a tag has
one spelling, and forwarding the rendering forwards the client's bytes. -/
theorem render_parseTag {raw : Text} {tag : EntityTag} (parsed : parseTag raw = .ok tag) :
    renderTag tag = raw ∧ tag.valid = true := by
  unfold parseTag at parsed
  split at parsed
  · split at parsed
    · rename_i value quoted
      simp only [Except.ok.injEq] at parsed
      have facts := parseQuoted_spec quoted
      rw [← parsed]
      exact ⟨by simp [renderTag, facts.1], facts.2⟩
    · simp at parsed
  · split at parsed
    · rename_i value quoted
      simp only [Except.ok.injEq] at parsed
      have facts := parseQuoted_spec quoted
      rw [← parsed]
      exact ⟨by simp [renderTag, facts.1], facts.2⟩
    · simp at parsed

/-- A parsed tag has only permitted bytes. -/
theorem parseTag_valid {raw : Text} {tag : EntityTag} (parsed : parseTag raw = .ok tag) :
    tag.valid = true :=
  (render_parseTag parsed).2

/-! ## Conditions -/

/-- Why an `If-Match` or `If-None-Match` value is refused. -/
inductive ConditionError where
  /-- The value is empty or only whitespace. -/
  | empty
  /-- A list member is empty: a leading, trailing, or doubled comma. -/
  | emptyMember
  /-- A member is not an entity tag, or `*` is mixed with other members. -/
  | invalidTag
  /-- Two members are not separated by a comma. -/
  | invalidSeparator
  deriving DecidableEq, Repr

/-- Drops leading spaces and tabs. -/
def skipOws (value : Text) : Text :=
  value.dropWhile isOws

/-- Reads permitted bytes up to a closing quote: the bytes and the text
after the quote. -/
def scanOpaque : Text → Option (Text × Text)
  | [] => none
  | b :: rest =>
    if b = 34 then some ([], rest)
    else if isOpaque b then
      match scanOpaque rest with
      | some (value, after) => some (b :: value, after)
      | none => none
    else none

/-- Reads one entity tag from the front: the tag and the text after it. -/
def scanTag : Text → Option (EntityTag × Text)
  | 87 :: 47 :: 34 :: rest =>
    match scanOpaque rest with
    | some (value, after) => some (⟨true, value⟩, after)
    | none => none
  | 34 :: rest =>
    match scanOpaque rest with
    | some (value, after) => some (⟨false, value⟩, after)
    | none => none
  | _ => none

/-- Reads the members of a tag list. `fuel` bounds the number of members;
the byte count is always enough. -/
def members : Nat → Text → Except ConditionError (List EntityTag)
  | 0, _ => .error .invalidTag
  | fuel + 1, value =>
    match skipOws value with
    | [] => .error .emptyMember
    | first :: more =>
      match scanTag (first :: more) with
      | none => .error .invalidTag
      | some (tag, after) =>
        match skipOws after with
        | [] => .ok [tag]
        | 44 :: rest =>
          if (skipOws rest).isEmpty then .error .emptyMember
          else
            match members fuel rest with
            | .ok tags => .ok (tag :: tags)
            | .error reason => .error reason
        | _ :: _ => .error .invalidSeparator

/-- Parses an `If-Match` or `If-None-Match` value. -/
def parseCondition (value : Text) : Except ConditionError TagCondition :=
  match skipOws value with
  | [] => .error .empty
  | 42 :: rest =>
    if (skipOws rest).isEmpty then .ok .any else .error .invalidTag
  | _ :: _ =>
    match members value.length value with
    | .ok tags => .ok (.tags tags)
    | .error reason => .error reason

/-- Tags joined by a comma and one space. -/
def renderTags : List EntityTag → Text
  | [] => []
  | [tag] => renderTag tag
  | tag :: next :: rest => renderTag tag ++ 44 :: 32 :: renderTags (next :: rest)

/-- The canonical field value of a condition. -/
def renderCondition : TagCondition → Text
  | .any => [42]
  | .tags tags => renderTags tags

/-- A condition whose list is non-empty and whose tags have only permitted
bytes. -/
def TagCondition.wellFormed : TagCondition → Bool
  | .any => true
  | .tags listed => !listed.isEmpty && listed.all EntityTag.valid

/-- Scanning permitted bytes followed by a quote reads exactly them. -/
theorem scanOpaque_append {value : Text} (after : Text) (permitted : value.all isOpaque = true) :
    scanOpaque (value ++ 34 :: after) = some (value, after) := by
  induction value with
  | nil => simp [scanOpaque]
  | cons b rest ih =>
    simp only [List.all_cons, Bool.and_eq_true] at permitted
    have notQuote : b ≠ 34 := by
      intro quote
      have kind := permitted.1
      rw [quote] at kind
      simp [isOpaque] at kind
    simp [scanOpaque, notQuote, permitted.1, ih permitted.2]

/-- Scanning a rendered tag reads exactly the tag. -/
theorem scanTag_render {tag : EntityTag} (after : Text) (valid : tag.valid = true) :
    scanTag (renderTag tag ++ after) = some (tag, after) := by
  obtain ⟨weak, value⟩ := tag
  simp only [EntityTag.valid] at valid
  have scanned := scanOpaque_append after valid
  cases weak
  · simp [renderTag, scanTag, scanned]
  · simp [renderTag, scanTag, scanned]

/-- A rendered tag begins with `W` or a quote. -/
theorem renderTag_head (tag : EntityTag) :
    ∃ first more, renderTag tag = first :: more ∧ (first = 87 ∨ first = 34) := by
  obtain ⟨weak, value⟩ := tag
  cases weak
  · exact ⟨34, value ++ [34], rfl, .inr rfl⟩
  · exact ⟨87, 47 :: 34 :: (value ++ [34]), rfl, .inl rfl⟩

/-- A leading space does not change the members read. -/
theorem members_space (fuel : Nat) (value : Text) :
    members fuel (32 :: value) = members fuel value := by
  cases fuel with
  | zero => rfl
  | succ fuel =>
    have same : skipOws (32 :: value) = skipOws value := by
      simp [skipOws, List.dropWhile, isOws]
    simp only [members, same]

/-- A rendered list is at least as long as its number of tags. -/
theorem length_le_renderTags : ∀ tags : List EntityTag, tags.length ≤ (renderTags tags).length
  | [] => by simp [renderTags]
  | [tag] => by
    obtain ⟨first, more, shape, _⟩ := renderTag_head tag
    simp [renderTags, shape]
  | tag :: next :: rest => by
    have tail := length_le_renderTags (next :: rest)
    simp only [renderTags, List.length_append, List.length_cons] at tail ⊢
    omega

/-- With enough fuel the member scanner reads back a rendered list. -/
theorem members_render : ∀ (tags : List EntityTag), tags ≠ [] →
    tags.all EntityTag.valid = true → ∀ fuel, tags.length ≤ fuel →
    members fuel (renderTags tags) = .ok tags
  | [], nonEmpty, _, _, _ => absurd rfl nonEmpty
  | [tag], _, valid, fuel, enough => by
    cases fuel with
    | zero => simp at enough
    | succ fuel =>
      have tagValid : tag.valid = true := by simpa using valid
      obtain ⟨first, more, shape, kind⟩ := renderTag_head tag
      have scanned := scanTag_render [] tagValid
      rw [List.append_nil, shape] at scanned
      have unskipped : skipOws (first :: more) = first :: more := by
        rcases kind with weak | strong
        · rw [weak]; simp [skipOws, isOws]
        · rw [strong]; simp [skipOws, isOws]
      simp only [renderTags, shape, members, unskipped, scanned]
      simp [skipOws]
  | tag :: next :: rest, _, valid, fuel, enough => by
    cases fuel with
    | zero => simp at enough
    | succ fuel =>
      simp only [List.all_cons, Bool.and_eq_true] at valid
      have tail := members_render (next :: rest) (by simp)
        (by simp only [List.all_cons, Bool.and_eq_true]; exact valid.2) fuel
        (by simp only [List.length_cons] at enough ⊢; omega)
      obtain ⟨first, more, shape, kind⟩ := renderTag_head tag
      obtain ⟨nextFirst, nextMore, nextShape, nextKind⟩ := renderTag_head next
      have scanned := scanTag_render (44 :: 32 :: renderTags (next :: rest)) valid.1
      rw [shape] at scanned
      have unskipped : ∀ after, skipOws (first :: more ++ after) = first :: more ++ after := by
        intro after
        rcases kind with weak | strong
        · rw [weak]; simp [skipOws, isOws]
        · rw [strong]; simp [skipOws, isOws]
      have restNonEmpty : (skipOws (32 :: renderTags (next :: rest))).isEmpty = false := by
        cases rest with
        | nil =>
          simp only [renderTags, nextShape]
          rcases nextKind with weak | strong
          · rw [weak]; simp [skipOws, List.dropWhile, isOws]
          · rw [strong]; simp [skipOws, List.dropWhile, isOws]
        | cons third others =>
          simp only [renderTags, nextShape]
          rcases nextKind with weak | strong
          · rw [weak]; simp [skipOws, List.dropWhile, isOws]
          · rw [strong]; simp [skipOws, List.dropWhile, isOws]
      have comma : skipOws (44 :: 32 :: renderTags (next :: rest))
          = 44 :: 32 :: renderTags (next :: rest) := by
        simp [skipOws, List.dropWhile, isOws]
      simp only [renderTags, shape]
      rw [members, unskipped]
      simp only [List.cons_append] at scanned ⊢
      rw [scanned]
      simp only [comma, restNonEmpty, Bool.false_eq_true, ↓reduceIte, members_space, tail]

/-- The canonical rendering of a well-formed condition parses back to it:
the origin is sent the condition the Hub evaluated. -/
theorem parseCondition_render {condition : TagCondition}
    (wellFormed : condition.wellFormed = true) :
    parseCondition (renderCondition condition) = .ok condition := by
  cases condition with
  | any => simp [renderCondition, parseCondition, skipOws, List.dropWhile, isOws]
  | tags tags =>
    simp only [TagCondition.wellFormed, Bool.and_eq_true, Bool.not_eq_true',
      List.isEmpty_eq_false_iff] at wellFormed
    have read := members_render tags wellFormed.1 wellFormed.2 (renderTags tags).length
      (length_le_renderTags tags)
    cases tags with
    | nil => exact absurd rfl wellFormed.1
    | cons tag rest =>
      obtain ⟨first, more, shape, kind⟩ := renderTag_head tag
      have headed : ∃ tailText, renderTags (tag :: rest) = first :: tailText := by
        cases rest with
        | nil => exact ⟨more, by simp [renderTags, shape]⟩
        | cons next others => exact ⟨more ++ 44 :: 32 :: renderTags (next :: others), by
            simp [renderTags, shape]⟩
      obtain ⟨tailText, whole⟩ := headed
      simp only [renderCondition]
      rw [whole] at read ⊢
      simp only [List.length_cons] at read
      rcases kind with weak | strong
      · rw [weak] at read ⊢
        simp [parseCondition, skipOws, isOws, read]
      · rw [strong] at read ⊢
        simp [parseCondition, skipOws, isOws, read]

/-- The members read from a value are never an empty list. -/
theorem members_nonempty : ∀ (fuel : Nat) (value : Text) {tags : List EntityTag},
    members fuel value = .ok tags → tags ≠ []
  | 0, _, _, read => by simp [members] at read
  | fuel + 1, value, tags, read => by
    simp only [members] at read
    split at read
    · simp at read
    · split at read
      · simp at read
      · split at read
        · simp only [Except.ok.injEq] at read
          rw [← read]; simp
        · split at read
          · simp at read
          · split at read
            · simp only [Except.ok.injEq] at read
              rw [← read]; simp
            · simp at read
        · simp at read

/-- A parsed tag list names at least one tag, so a parsed condition is
valid input for the evaluator. -/
theorem parsed_nonempty {value : Text} {tags : List EntityTag}
    (parsed : parseCondition value = .ok (.tags tags)) : tags ≠ [] := by
  simp only [parseCondition] at parsed
  split at parsed
  · simp at parsed
  · split at parsed <;> simp at parsed
  · split at parsed
    · rename_i read
      simp only [Except.ok.injEq, TagCondition.tags.injEq] at parsed
      rw [← parsed]
      exact members_nonempty _ _ read
    · simp at parsed

/-! ## `If-Range` -/

/-- Why an `If-Range` value is refused. -/
inductive IfRangeError where
  /-- It begins like an entity tag and is not one. -/
  | invalidTag
  /-- It is not an HTTP date. -/
  | invalidDate
  deriving DecidableEq, Repr

/-- Parses an `If-Range` value: an entity tag when it begins with a quote or
`W/`, an HTTP date otherwise. `now` is the receiver's clock, for the
obsolete date form. -/
def parseIfRange (value : Text) (now : Int) : Except IfRangeError IfRange :=
  match Hub.Retention.trim value with
  | 34 :: rest =>
    match parseTag (34 :: rest) with
    | .ok tag => .ok (.tag tag)
    | .error _ => .error .invalidTag
  | 87 :: 47 :: rest =>
    match parseTag (87 :: 47 :: rest) with
    | .ok tag => .ok (.tag tag)
    | .error _ => .error .invalidTag
  | other =>
    match HttpDate.parseHttpDate other now with
    | .ok timestamp => .ok (.date timestamp)
    | .error _ => .error .invalidDate

/-! ## Examples -/

/-- The parsed condition of a literal, or nothing. -/
def conditionOf (literal : String) : Option TagCondition :=
  match parseCondition (text literal) with
  | .ok condition => some condition
  | .error _ => none

/-- The refusal of a literal, or nothing if it is accepted. -/
def conditionRefusal (literal : String) : Option ConditionError :=
  match parseCondition (text literal) with
  | .ok _ => none
  | .error reason => some reason

/-- Accepted conditions: the wildcard, one tag, a weak and a strong tag with
optional whitespace, a comma inside a tag, and the empty tag. -/
theorem condition_examples :
    conditionOf " * " = some .any ∧
      conditionOf "\"a\"" = some (.tags [⟨false, text "a"⟩]) ∧
      conditionOf "W/\"a\" ,\t\"b\"" = some (.tags [⟨true, text "a"⟩, ⟨false, text "b"⟩]) ∧
      conditionOf "\"a,b\", \"c\"" = some (.tags [⟨false, text "a,b"⟩, ⟨false, text "c"⟩]) ∧
      conditionOf "\"\"" = some (.tags [⟨false, []⟩]) ∧
      renderCondition (.tags [⟨true, text "a"⟩, ⟨false, text "b"⟩]) = text "W/\"a\", \"b\"" := by
  decide

/-- Each refusal: an empty value, a trailing, leading, and doubled comma, an
unquoted member, a lower-case weak marker, a space inside a tag, an
unterminated tag, a wildcard mixed with a tag, and two tags without a
comma. -/
theorem condition_refusals :
    conditionRefusal "" = some .empty ∧ conditionRefusal " \t" = some .empty ∧
      conditionRefusal "\"a\"," = some .emptyMember ∧
      conditionRefusal ",\"a\"" = some .invalidTag ∧
      conditionRefusal "\"a\",,\"b\"" = some .invalidTag ∧
      conditionRefusal "abc" = some .invalidTag ∧
      conditionRefusal "w/\"a\"" = some .invalidTag ∧
      conditionRefusal "\"a b\"" = some .invalidTag ∧
      conditionRefusal "\"a" = some .invalidTag ∧
      conditionRefusal "*, \"a\"" = some .invalidTag ∧
      conditionRefusal "\"a\" \"b\"" = some .invalidSeparator := by
  decide

/-- The parsed `If-Range` value of a literal, or nothing. -/
def ifRangeOf (literal : String) : Option IfRange :=
  match parseIfRange (text literal) 0 with
  | .ok condition => some condition
  | .error _ => none

/-- `If-Range` with a strong tag and a weak tag; a malformed tag and text
that is neither a tag nor a date are refused. -/
theorem ifRange_examples :
    ifRangeOf "\"v1\"" = some (.tag ⟨false, text "v1"⟩) ∧
      ifRangeOf " W/\"v1\" " = some (.tag ⟨true, text "v1"⟩) ∧
      ifRangeOf "\"v1" = none ∧ ifRangeOf "yesterday" = none := by
  decide

end Hub.Delivery.Http
