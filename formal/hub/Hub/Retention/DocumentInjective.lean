import Hub.Retention.DocumentJson

/-!
# The canonical JSON text determines the selector document

`Hub.Retention.DocumentJson` defines the exact text the selector digest is
computed over. This module proves that the text identifies the document:
two documents with the same text are the same document
(`renderSpec_injective`), so two selectors with the same canonical text
have the same canonical document (`canonicalText_injective`). With that, the
only thing between "equal digests" and "equal selections" is the hash
function, and `same_digest_same_selection` states the whole chain with that
one hypothesis.

## Design

* **Every value in the document is self-delimiting where it stands.** A
  value is always followed by a comma or a closing brace. A string ends at
  its unescaped closing quote, an array at its closing bracket, and an
  object at its closing brace, whatever follows. A decimal count has no
  closing character, but a comma or a brace is not a digit, so the count
  ends where the digits end (`number_delimited`). `Delimited` is the common
  statement: two values, each followed by a comma or a brace, that produce
  the same text are the same value followed by the same text.
* **A member name is a string, so it cannot be confused with another.** A
  member is its quoted name, a colon, and its value. Two members with the
  same text have the same name (`quoted_prefix_free`) and, the names in one
  object being distinct, stand for the same slot.
* **Omission is unambiguous.** An object is a fixed, ordered list of slots,
  each present or omitted (`slotList`). The present members carry their
  names, so the list of present members determines which slots were
  present and what each held (`slotList_injective`). An omitted member and
  a present one never render alike.
* **One theorem covers the document and its three nested objects.**
  `object_prefix_free` is proved once for any object with distinct member
  names and self-delimiting values. It is applied to the channel-target,
  recent-release, and SemVer terms, and then to the document, whose values
  are those terms, arrays of strings, and `true`.
* **The requirement is the parser's output.** A requirement's spelling
  determines the requirement only when every conjunction has a comparator:
  the empty requirement, which matches nothing, and the requirement with
  one empty conjunction, which matches everything, both spell as the empty
  text. The parser produces neither (`Requirement.WF`), and
  canonicalization keeps a parsed requirement well formed, so `Formed`
  requires it of a document. A store that could hold an unparsed
  requirement structure would need a different rendering.

## What an implementer must do

Compute the digest over exactly `canonicalText`. Store only selectors whose
SemVer requirement came out of the requirement parser. Compare digests, not
re-serialized documents, when deciding whether a refresh evaluated the
current selector.

## Assumptions

SHA-256 does not collide on the two documents being compared. It appears
as the hypothesis `noCollision` of `same_digest_same_selection` and nowhere
else; nothing is assumed about the JSON rendering.

## Theorems

* `renderSpec_injective`: formed documents with the same JSON text are
  equal.
* `canonicalText_injective`: formed selectors with the same canonical text
  have the same canonical document.
* `same_digest_same_selection`: if the digest function does not collide on
  the canonical texts of two formed selectors, equal digests mean the two
  select the same roots from every registry on which both evaluate.
* `object_prefix_free`: an object with distinct member names and
  self-delimiting values, followed by any text, determines which members
  are present, their values, and the text.
* `unformed_requirements_collide`: without the requirement that
  conjunctions are non-empty, two documents that select differently have
  the same text.

Supporting lemmas:

* `number_small`, `number_step`, `number_spec`, `number_injective`,
  `digits_prefix_free`, `number_delimited`: the decimal count.
* `true_delimited`, `quoted_delimited`, `array_delimited`,
  `object_delimited`: each kind of value is self-delimiting.
* `seq_prefix_free`, `object_seq`: a comma-separated list of
  self-delimiting items and its closing brace.
* `slotList_mem_cons`, `slotList_index`, `slotList_aligned`,
  `aligned_length`, `slotList_injective`: present members against slots.
* `flagSlot_some`, `flagSlot_injective`, `flag_aligned`: a flag's slot.
* `channelValue_object`, `channel_aligned`, `channel_prefix_free`,
  `recentValue_object`, `recent_aligned`, `recent_prefix_free`,
  `semverValue_object`, `semver_aligned`, `semver_prefix_free`: the three
  nested terms.
* `render_injective_wf`: well-formed requirements with the same spelling
  are equal.
* `renderSpec_object`, `top_aligned`, `mapSlot_injective`, `tagsSlot_injective`,
  `canonicalize_formed`, `Formed.versions`: the document.
-/

namespace Hub.Retention.Selector

/-! ## What follows a value -/

/-- A text that begins with a comma or a closing brace: what follows a
member value inside an object. -/
def Follows (rest : Text) : Prop :=
  ∃ tail, rest = 44 :: tail ∨ rest = 125 :: tail

/-- Two value texts are told apart where they stand: followed by a comma or
a closing brace, they produce the same text only if they are the same value
followed by the same text. -/
def Delimited (first second : Text) : Prop :=
  ∀ r1 r2, Follows r1 → Follows r2 → first ++ r1 = second ++ r2 → first = second ∧ r1 = r2

/-- The literal `true` is self-delimiting. -/
theorem true_delimited : Delimited trueText trueText :=
  fun _ _ _ _ same => ⟨rfl, List.append_cancel_left same⟩

/-- A JSON string is self-delimiting. -/
theorem quoted_delimited (a b : Text) : Delimited (quoted a) (quoted b) := by
  intro r1 r2 _ _ same
  obtain ⟨equal, rest⟩ := quoted_prefix_free same
  exact ⟨by rw [equal], rest⟩

/-- A JSON array of strings is self-delimiting. -/
theorem array_delimited (a b : List Text) : Delimited (array a) (array b) := by
  intro r1 r2 _ _ same
  simp only [array, List.cons_append, List.cons.injEq, true_and] at same
  obtain ⟨equal, rest⟩ := elems_prefix_free same
  exact ⟨by rw [equal], rest⟩

/-! ## The decimal count -/

/-- The number a digit string denotes. -/
def numberValue (digits : Text) : Nat :=
  digits.foldl (fun total c => total * 10 + (c - 48)) 0

/-- The character of a decimal digit. -/
theorem digitChar_small : ∀ n, n < 10 → (Nat.digitChar n).toNat = 48 + n := by
  decide

/-- A number below ten is one digit. -/
theorem number_small {n : Nat} (small : n < 10) : number n = [48 + n] := by
  simp [number, Nat.toDigits_of_lt_base small, digitChar_small n small]

/-- A number of ten or more is the digits of its tenth followed by its last
digit. -/
theorem number_step {n : Nat} (large : 10 ≤ n) : number n = number (n / 10) ++ [48 + n % 10] := by
  have last : n % 10 < 10 := by omega
  have split := Nat.toDigits_append_toDigits (b := 10) (n := n / 10) (d := n % 10)
    (by omega) (by omega) last
  have whole : 10 * (n / 10) + n % 10 = n := Nat.div_add_mod n 10
  rw [whole] at split
  simp only [number, ← split, List.map_append, Nat.toDigits_of_lt_base last, List.map_cons,
    List.map_nil, digitChar_small _ last]

/-- The decimal text of a number consists of digits and denotes the number.
-/
theorem number_spec (n : Nat) :
    (∀ c ∈ number n, 48 ≤ c ∧ c ≤ 57) ∧ numberValue (number n) = n := by
  induction n using Nat.strongRecOn with
  | _ n ih =>
    by_cases small : n < 10
    · rw [number_small small]
      refine ⟨?_, ?_⟩
      · intro c member
        simp only [List.mem_singleton] at member
        omega
      · simp [numberValue]
    · obtain ⟨digits, value⟩ := ih (n / 10) (by omega)
      rw [number_step (by omega)]
      refine ⟨?_, ?_⟩
      · intro c member
        rcases List.mem_append.mp member with early | last
        · exact digits c early
        · simp only [List.mem_singleton] at last
          omega
      · simp only [numberValue, List.foldl_append, List.foldl_cons, List.foldl_nil] at value ⊢
        rw [value]
        omega

/-- Numbers with the same decimal text are equal. -/
theorem number_injective {n m : Nat} (same : number n = number m) : n = m := by
  rw [← (number_spec n).2, ← (number_spec m).2, same]

/-- Two digit strings, each followed by a comma or a brace, produce the same
text only if they are the same digits followed by the same text. -/
theorem digits_prefix_free : ∀ {a b r1 r2 : Text}, (∀ c ∈ a, 48 ≤ c ∧ c ≤ 57) →
    (∀ c ∈ b, 48 ≤ c ∧ c ≤ 57) → Follows r1 → Follows r2 → a ++ r1 = b ++ r2 →
    a = b ∧ r1 = r2
  | [], [], _, _, _, _, _, _, same => ⟨rfl, by simpa using same⟩
  | [], d :: rest, _, _, _, digits, ⟨tail, shape⟩, _, same => by
    have digit := digits d (by simp)
    rcases shape with shape | shape <;> rw [shape] at same <;>
      simp only [List.nil_append, List.cons_append, List.cons.injEq] at same <;> omega
  | c :: rest, [], _, _, digits, _, _, ⟨tail, shape⟩, same => by
    have digit := digits c (by simp)
    rcases shape with shape | shape <;> rw [shape] at same <;>
      simp only [List.nil_append, List.cons_append, List.cons.injEq] at same <;> omega
  | c :: rest, d :: others, r1, r2, digitsA, digitsB, f1, f2, same => by
    simp only [List.cons_append, List.cons.injEq] at same
    obtain ⟨equal, remainder⟩ := digits_prefix_free
      (fun x member => digitsA x (List.mem_cons_of_mem _ member))
      (fun x member => digitsB x (List.mem_cons_of_mem _ member)) f1 f2 same.2
    exact ⟨by rw [same.1, equal], remainder⟩

/-- A decimal count is self-delimiting where it stands: a comma or a brace
is not a digit. -/
theorem number_delimited (n m : Nat) : Delimited (number n) (number m) :=
  fun _ _ f1 f2 same => digits_prefix_free (number_spec n).1 (number_spec m).1 f1 f2 same

/-! ## Comma-separated items -/

/-- Items separated by commas and closed by a brace. -/
def seq : List Text → Text
  | [] => [125]
  | [item] => item ++ [125]
  | item :: next :: rest => item ++ 44 :: seq (next :: rest)

/-- An object is an opening brace and its members as `seq` writes them. -/
theorem object_seq (members : List Text) : object members = 123 :: seq members := by
  have joined : ∀ items : List Text, join [44] items ++ [125] = seq items := by
    intro items
    induction items with
    | nil => rfl
    | cons item rest ih =>
      cases rest with
      | nil => rfl
      | cons next rest =>
        simp only [join, seq, List.append_assoc, List.cons_append, List.nil_append, ih]
  simp only [object, List.cons_append, joined]

/-- A list of items, each self-delimiting against each item of the other
list and none beginning with a closing brace, is determined by its `seq`
text followed by any text. -/
theorem seq_prefix_free {α : Type} {render : α → Text} : ∀ {xs ys : List α} {r1 r2 : Text},
    (∀ a ∈ xs, ∀ b ∈ ys, ∀ t1 t2, Follows t1 → Follows t2 →
      render a ++ t1 = render b ++ t2 → a = b ∧ t1 = t2) →
    (∀ a ∈ xs ++ ys, ∀ t u, render a ++ t ≠ 125 :: u) →
    seq (xs.map render) ++ r1 = seq (ys.map render) ++ r2 → xs = ys ∧ r1 = r2
  | [], [], _, _, _, _, same => ⟨rfl, by simpa [seq] using same⟩
  | [], [v], _, _, _, start, same => by
    simp only [List.map_nil, List.map_cons, seq, List.append_assoc] at same
    exact absurd same.symm (start v (by simp) _ _)
  | [], v :: w :: rest, _, _, _, start, same => by
    simp only [List.map_nil, List.map_cons, seq, List.append_assoc] at same
    exact absurd same.symm (start v (by simp) _ _)
  | [u], [], _, _, _, start, same => by
    simp only [List.map_nil, List.map_cons, seq, List.append_assoc] at same
    exact absurd same (start u (by simp) _ _)
  | u :: x :: rest, [], _, _, _, start, same => by
    simp only [List.map_nil, List.map_cons, seq, List.append_assoc] at same
    exact absurd same (start u (by simp) _ _)
  | [u], [v], r1, r2, apart, _, same => by
    simp only [List.map_nil, List.map_cons, seq, List.append_assoc, List.singleton_append] at same
    obtain ⟨equal, tail⟩ := apart u (by simp) v (by simp) _ _ ⟨r1, .inr rfl⟩ ⟨r2, .inr rfl⟩ same
    simp only [List.cons.injEq, true_and] at tail
    exact ⟨by rw [equal], tail⟩
  | [u], v :: w :: rest, r1, _, apart, _, same => by
    simp only [List.map_nil, List.map_cons, seq, List.append_assoc, List.cons_append] at same
    obtain ⟨_, tail⟩ := apart u (by simp) v (by simp) _ _ ⟨r1, .inr rfl⟩ ⟨_, .inl rfl⟩ same
    simp at tail
  | u :: x :: rest, [v], _, r2, apart, _, same => by
    simp only [List.map_nil, List.map_cons, seq, List.append_assoc, List.cons_append] at same
    obtain ⟨_, tail⟩ := apart u (by simp) v (by simp) _ _ ⟨_, .inl rfl⟩ ⟨r2, .inr rfl⟩ same
    simp at tail
  | u :: x :: rest, v :: w :: others, r1, r2, apart, start, same => by
    simp only [List.map_cons, seq, List.append_assoc, List.cons_append] at same
    obtain ⟨equal, tail⟩ := apart u (by simp) v (by simp) _ _ ⟨_, .inl rfl⟩ ⟨_, .inl rfl⟩ same
    simp only [List.cons.injEq, true_and] at tail
    have later : seq ((x :: rest).map render) ++ r1 = seq ((w :: others).map render) ++ r2 := by
      simpa only [List.map_cons] using tail
    obtain ⟨lists, remainder⟩ := seq_prefix_free (xs := x :: rest) (ys := w :: others)
      (fun a inA b inB => apart a (List.mem_cons_of_mem _ inA) b (List.mem_cons_of_mem _ inB))
      (fun a member => start a (by
        rcases List.mem_append.mp member with inA | inB
        · exact List.mem_append_left _ (List.mem_cons_of_mem _ inA)
        · exact List.mem_append_right _ (List.mem_cons_of_mem _ inB)))
      later
    exact ⟨by rw [equal, lists], remainder⟩

/-! ## Objects with optional members -/

/-- The present members of an object: each slot that holds a value, with its
position, numbered from `start`. -/
def slotList : List (Option Text) → Nat → List (Nat × Text)
  | [], _ => []
  | none :: rest, start => slotList rest (start + 1)
  | some value :: rest, start => (start, value) :: slotList rest (start + 1)

/-- An object: an opening brace and, for each present slot, its quoted
name, a colon, and its value, separated by commas, then a closing brace. -/
def objectText (name : Nat → Text) (slots : List (Option Text)) : Text :=
  123 :: seq ((slotList slots 0).map (fun item => quoted (name item.1) ++ 58 :: item.2))

/-- Two lists of slots whose values, position by position, are told apart
where they stand. -/
def Aligned : List (Option Text) → List (Option Text) → Prop
  | [], [] => True
  | first :: rest, second :: others =>
    (∀ v w, first = some v → second = some w → Delimited v w) ∧ Aligned rest others
  | _, _ => False

/-- A present member is the first slot's value or a later slot's. -/
theorem slotList_mem_cons {slot : Option Text} {rest : List (Option Text)} {start index : Nat}
    {value : Text} : (index, value) ∈ slotList (slot :: rest) start ↔
      (index = start ∧ slot = some value) ∨ (index, value) ∈ slotList rest (start + 1) := by
  cases slot with
  | none => simp [slotList]
  | some held =>
    simp only [slotList, List.mem_cons, Prod.mk.injEq, Option.some.injEq]
    constructor
    · rintro (⟨at_, equal⟩ | later)
      · exact .inl ⟨at_, equal.symm⟩
      · exact .inr later
    · rintro (⟨at_, equal⟩ | later)
      · exact .inl ⟨at_, equal.symm⟩
      · exact .inr later

/-- A present member's position is one of the slots'. -/
theorem slotList_index : ∀ {slots : List (Option Text)} {start index : Nat} {value : Text},
    (index, value) ∈ slotList slots start → start ≤ index ∧ index < start + slots.length
  | [], _, _, _, member => by simp [slotList] at member
  | slot :: rest, start, index, value, member => by
    rcases slotList_mem_cons.mp member with ⟨at_, _⟩ | later
    · simp only [List.length_cons]; omega
    · have bound := slotList_index later
      simp only [List.length_cons]; omega

/-- Present members at the same position of aligned slot lists hold values
that are told apart where they stand. -/
theorem slotList_aligned : ∀ {first second : List (Option Text)} {start index : Nat} {v w : Text},
    Aligned first second → (index, v) ∈ slotList first start →
    (index, w) ∈ slotList second start → Delimited v w
  | [], [], _, _, _, _, _, inFirst, _ => by simp [slotList] at inFirst
  | [], _ :: _, _, _, _, _, aligned, _, _ => absurd aligned (by simp [Aligned])
  | _ :: _, [], _, _, _, _, aligned, _, _ => absurd aligned (by simp [Aligned])
  | a :: rest, b :: others, start, index, v, w, aligned, inFirst, inSecond => by
    simp only [Aligned] at aligned
    rcases slotList_mem_cons.mp inFirst with ⟨atA, heldA⟩ | laterA
    · rcases slotList_mem_cons.mp inSecond with ⟨_, heldB⟩ | laterB
      · exact aligned.1 v w heldA heldB
      · have bound := (slotList_index laterB).1
        omega
    · rcases slotList_mem_cons.mp inSecond with ⟨atB, _⟩ | laterB
      · have bound := (slotList_index laterA).1
        omega
      · exact slotList_aligned aligned.2 laterA laterB

/-- Aligned slot lists have the same length. -/
theorem aligned_length : ∀ {first second : List (Option Text)}, Aligned first second →
    first.length = second.length
  | [], [], _ => rfl
  | [], _ :: _, aligned => absurd aligned (by simp [Aligned])
  | _ :: _, [], aligned => absurd aligned (by simp [Aligned])
  | _ :: rest, _ :: others, aligned => by
    simp only [Aligned] at aligned
    simp only [List.length_cons, aligned_length aligned.2]

/-- The present members determine the slots: which are present and what
each holds. -/
theorem slotList_injective : ∀ {first second : List (Option Text)} {start : Nat},
    first.length = second.length → slotList first start = slotList second start → first = second
  | [], [], _, _, _ => rfl
  | [], _ :: _, _, lengths, _ => by simp at lengths
  | _ :: _, [], _, lengths, _ => by simp at lengths
  | a :: rest, b :: others, start, lengths, same => by
    have tailLengths : rest.length = others.length := by simpa using lengths
    cases a with
    | none =>
      cases b with
      | none =>
        simp only [slotList] at same
        rw [slotList_injective tailLengths same]
      | some w =>
        simp only [slotList] at same
        have member : (start, w) ∈ slotList rest (start + 1) := by rw [same]; simp
        have bound := (slotList_index member).1
        omega
    | some v =>
      cases b with
      | none =>
        simp only [slotList] at same
        have member : (start, v) ∈ slotList others (start + 1) := by rw [← same]; simp
        have bound := (slotList_index member).1
        omega
      | some w =>
        simp only [slotList, List.cons.injEq, Prod.mk.injEq, true_and] at same
        rw [same.1, slotList_injective tailLengths same.2]

/-- An object with distinct member names and aligned slots, followed by any
text, determines its slots and that text. No content of one member can be
read as another member, as an omitted member, or as the end of the object.
-/
theorem object_prefix_free (name : Nat → Text) {first second : List (Option Text)}
    (aligned : Aligned first second)
    (distinct : ∀ i, i < first.length → ∀ j, j < first.length → name i = name j → i = j)
    {r1 r2 : Text} (same : objectText name first ++ r1 = objectText name second ++ r2) :
    first = second ∧ r1 = r2 := by
  have lengths := aligned_length aligned
  simp only [objectText, List.cons_append, List.cons.injEq, true_and] at same
  have members := seq_prefix_free (xs := slotList first 0) (ys := slotList second 0)
    (render := fun item => quoted (name item.1) ++ 58 :: item.2)
    (by
      intro a inA b inB t1 t2 f1 f2 equal
      obtain ⟨i, v⟩ := a
      obtain ⟨j, w⟩ := b
      simp only [List.append_assoc, List.cons_append] at equal
      obtain ⟨names, values⟩ := quoted_prefix_free equal
      simp only [List.cons.injEq, true_and] at values
      have boundA := (slotList_index inA).2
      have boundB := (slotList_index inB).2
      have position : i = j := distinct i (by omega) j (by omega) names
      rw [← position] at inB
      obtain ⟨equalValue, remainder⟩ := slotList_aligned aligned inA inB t1 t2 f1 f2 values
      exact ⟨by rw [position, equalValue], remainder⟩)
    (by
      intro a _ t u equal
      simp [quoted] at equal)
    same
  exact ⟨slotList_injective lengths members.1, members.2⟩

/-- Objects over the same member names with aligned slots are told apart
where they stand. -/
theorem object_delimited (name : Nat → Text) {first second : List (Option Text)}
    (aligned : Aligned first second)
    (distinct : ∀ i, i < first.length → ∀ j, j < first.length → name i = name j → i = j) :
    Delimited (objectText name first) (objectText name second) := by
  intro r1 r2 _ _ same
  obtain ⟨equal, rest⟩ := object_prefix_free name aligned distinct same
  exact ⟨by rw [equal], rest⟩

/-! ## Flags -/

/-- A flag's slot: `true` when set, omitted otherwise. -/
def flagSlot (flag : Bool) : Option Text :=
  if flag then some trueText else none

/-- A present flag holds `true`. -/
theorem flagSlot_some {flag : Bool} {value : Text} (held : flagSlot flag = some value) :
    value = trueText := by
  cases flag <;> simp [flagSlot] at held
  exact held.symm

/-- Flags with the same slot are equal. -/
theorem flagSlot_injective {a b : Bool} (same : flagSlot a = flagSlot b) : a = b := by
  cases a <;> cases b <;> simp [flagSlot] at same <;> rfl

/-- Two flag slots are told apart where they stand. -/
theorem flag_aligned (a b : Bool) :
    ∀ v w, flagSlot a = some v → flagSlot b = some w → Delimited v w := by
  intro v w heldA heldB
  rw [flagSlot_some heldA, flagSlot_some heldB]
  exact true_delimited

/-! ## The channel-target term -/

/-- The member names of a channel-target term. -/
def channelName : Nat → Text
  | 0 => text "all"
  | _ => text "names"

/-- The slots of a channel-target term: `all`, then `names`. -/
def channelSlots : Channels → List (Option Text)
  | .all => [some trueText, none]
  | .names names => [none, if names.isEmpty then none else some (array names)]

/-- The JSON value of a channel-target term. -/
def channelValue : Channels → Text
  | .all => object [member "all" trueText]
  | .names names => object (if names.isEmpty then [] else [member "names" (array names)])

/-- The channel-target term is an object over its two slots. -/
theorem channelValue_object (channels : Channels) :
    channelValue channels = objectText channelName (channelSlots channels) := by
  cases channels with
  | all => rfl
  | names names => cases names <;> rfl

/-- The slots of two channel-target terms are aligned. -/
theorem channel_aligned (a b : Channels) : Aligned (channelSlots a) (channelSlots b) := by
  have names : ∀ (x y : List Text) (v w : Text),
      (if x.isEmpty then none else some (array x)) = some v →
      (if y.isEmpty then none else some (array y)) = some w → Delimited v w := by
    intro x y v w heldA heldB
    split at heldA
    · simp at heldA
    · split at heldB
      · simp at heldB
      · simp only [Option.some.injEq] at heldA heldB
        rw [← heldA, ← heldB]
        exact array_delimited x y
  cases a <;> cases b <;> simp only [channelSlots, Aligned, and_true]
  · exact ⟨fun v w heldA heldB => by
      simp only [Option.some.injEq] at heldA heldB
      rw [← heldA, ← heldB]; exact true_delimited, fun _ _ held => by simp at held⟩
  · exact ⟨fun _ _ _ held => by simp at held, fun _ _ held => by simp at held⟩
  · exact ⟨fun _ _ held => by simp at held, fun _ _ _ held => by simp at held⟩
  · exact ⟨fun _ _ held => by simp at held, names _ _⟩

/-- The member names of a channel-target term are distinct. -/
theorem channelName_distinct :
    ∀ i, i < 2 → ∀ j, j < 2 → channelName i = channelName j → i = j := by
  decide

/-- A channel-target term followed by any text determines the term and the
text. -/
theorem channel_prefix_free {a b : Channels} {r1 r2 : Text}
    (same : channelValue a ++ r1 = channelValue b ++ r2) : a = b ∧ r1 = r2 := by
  rw [channelValue_object, channelValue_object] at same
  have distinct : ∀ i, i < (channelSlots a).length → ∀ j, j < (channelSlots a).length →
      channelName i = channelName j → i = j := by
    cases a <;> exact channelName_distinct
  obtain ⟨slots, rest⟩ := object_prefix_free channelName (channel_aligned a b) distinct same
  refine ⟨?_, rest⟩
  cases a with
  | all => cases b <;> simp [channelSlots] at slots ⊢
  | names x =>
    cases b with
    | all => simp [channelSlots] at slots
    | names y =>
      simp only [channelSlots, List.cons.injEq, true_and, and_true] at slots
      cases x with
      | nil =>
        cases y with
        | nil => rfl
        | cons _ _ => simp at slots
      | cons u us =>
        cases y with
        | nil => simp at slots
        | cons w ws =>
          simp only [List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at slots
          rw [array_injective slots]

/-! ## The recent-release term -/

/-- The member names of a recent-release term. -/
def recentName : Nat → Text
  | 0 => text "count"
  | _ => text "includePrereleases"

/-- The slots of a recent-release term: the count unless zero, then the
prerelease flag. -/
def recentSlots (term : Nat × Bool) : List (Option Text) :=
  [if term.1 = 0 then none else some (number term.1), flagSlot term.2]

/-- The JSON value of a recent-release term. -/
def recentValue (term : Nat × Bool) : Text :=
  object ((if term.1 = 0 then [] else [member "count" (number term.1)])
    ++ (if term.2 then [member "includePrereleases" trueText] else []))

/-- The recent-release term is an object over its two slots. -/
theorem recentValue_object (term : Nat × Bool) :
    recentValue term = objectText recentName (recentSlots term) := by
  obtain ⟨count, pre⟩ := term
  rw [recentValue, object_seq]
  by_cases zero : count = 0 <;> cases pre <;>
    simp [zero, objectText, recentSlots, flagSlot, slotList, member, recentName]

/-- The slots of two recent-release terms are aligned. -/
theorem recent_aligned (a b : Nat × Bool) : Aligned (recentSlots a) (recentSlots b) := by
  refine ⟨?_, flag_aligned a.2 b.2, trivial⟩
  intro v w heldA heldB
  split at heldA
  · simp at heldA
  · split at heldB
    · simp at heldB
    · simp only [Option.some.injEq] at heldA heldB
      rw [← heldA, ← heldB]
      exact number_delimited a.1 b.1

/-- The member names of a recent-release term are distinct. -/
theorem recentName_distinct :
    ∀ i, i < 2 → ∀ j, j < 2 → recentName i = recentName j → i = j := by
  decide

/-- A recent-release term followed by any text determines the count, the
flag, and the text. -/
theorem recent_prefix_free {a b : Nat × Bool} {r1 r2 : Text}
    (same : recentValue a ++ r1 = recentValue b ++ r2) : a = b ∧ r1 = r2 := by
  rw [recentValue_object, recentValue_object] at same
  obtain ⟨slots, rest⟩ :=
    object_prefix_free recentName (recent_aligned a b) recentName_distinct same
  refine ⟨?_, rest⟩
  obtain ⟨countA, preA⟩ := a
  obtain ⟨countB, preB⟩ := b
  simp only [recentSlots, List.cons.injEq, and_true] at slots
  have flags := flagSlot_injective slots.2
  have counts : countA = countB := by
    have first := slots.1
    by_cases zeroA : countA = 0 <;> by_cases zeroB : countB = 0 <;>
      simp only [zeroA, zeroB, ↓reduceIte, Option.some.injEq, reduceCtorEq] at first
    · rw [zeroA, zeroB]
    · exact number_injective first
  rw [counts, flags]

/-! ## The SemVer term -/

/-- The member names of a SemVer term. -/
def semverName : Nat → Text
  | 0 => text "includePrereleases"
  | _ => text "requirement"

/-- The slots of a SemVer term: the prerelease flag, then the requirement's
spelling unless it is empty. -/
def semverSlots (term : Requirement.Requirement × Bool) : List (Option Text) :=
  [flagSlot term.2,
    if (Requirement.render term.1).isEmpty then none
    else some (quoted (Requirement.render term.1))]

/-- The JSON value of a SemVer term. -/
def semverValue (term : Requirement.Requirement × Bool) : Text :=
  object ((if term.2 then [member "includePrereleases" trueText] else [])
    ++ (if (Requirement.render term.1).isEmpty then []
      else [member "requirement" (quoted (Requirement.render term.1))]))

/-- The SemVer term is an object over its two slots. -/
theorem semverValue_object (term : Requirement.Requirement × Bool) :
    semverValue term = objectText semverName (semverSlots term) := by
  obtain ⟨requirement, pre⟩ := term
  rw [semverValue, object_seq]
  cases empty : (Requirement.render requirement).isEmpty <;> cases pre <;>
    simp [empty, objectText, semverSlots, flagSlot, slotList, member, semverName]

/-- The slots of two SemVer terms are aligned. -/
theorem semver_aligned (a b : Requirement.Requirement × Bool) :
    Aligned (semverSlots a) (semverSlots b) := by
  refine ⟨flag_aligned a.2 b.2, ?_, trivial⟩
  intro v w heldA heldB
  split at heldA
  · simp at heldA
  · split at heldB
    · simp at heldB
    · simp only [Option.some.injEq] at heldA heldB
      rw [← heldA, ← heldB]
      exact quoted_delimited _ _

/-- The member names of a SemVer term are distinct. -/
theorem semverName_distinct :
    ∀ i, i < 2 → ∀ j, j < 2 → semverName i = semverName j → i = j := by
  decide

/-- Well-formed requirements with the same spelling are equal: the spelling
parses back to the structure. -/
theorem render_injective_wf {a b : Requirement.Requirement} (formedA : Requirement.WF a)
    (formedB : Requirement.WF b) (same : Requirement.render a = Requirement.render b) : a = b := by
  have first := Requirement.parseRaw_render formedA
  rw [same, Requirement.parseRaw_render formedB] at first
  exact (Except.ok.inj first).symm

/-- A SemVer term with a well-formed requirement, followed by any text,
determines the requirement, the flag, and the text. -/
theorem semver_prefix_free {a b : Requirement.Requirement × Bool} {r1 r2 : Text}
    (formedA : Requirement.WF a.1) (formedB : Requirement.WF b.1)
    (same : semverValue a ++ r1 = semverValue b ++ r2) : a = b ∧ r1 = r2 := by
  rw [semverValue_object, semverValue_object] at same
  obtain ⟨slots, rest⟩ :=
    object_prefix_free semverName (semver_aligned a b) semverName_distinct same
  refine ⟨?_, rest⟩
  obtain ⟨requirementA, preA⟩ := a
  obtain ⟨requirementB, preB⟩ := b
  simp only [semverSlots, List.cons.injEq, and_true] at slots
  have flags := flagSlot_injective slots.1
  have spellings : Requirement.render requirementA = Requirement.render requirementB := by
    have second := slots.2
    cases emptyA : (Requirement.render requirementA).isEmpty <;>
      cases emptyB : (Requirement.render requirementB).isEmpty <;>
      simp only [emptyA, emptyB, ↓reduceIte, Option.some.injEq, reduceCtorEq,
        Bool.false_eq_true] at second
    · exact (quoted_prefix_free (r1 := []) (r2 := []) (by rw [second])).1
    · rw [List.isEmpty_iff.mp emptyA, List.isEmpty_iff.mp emptyB]
  have requirements : requirementA = requirementB :=
    render_injective_wf formedA formedB spellings
  rw [requirements, flags]

/-! ## The document -/

/-- The member names of the document, in byte order. -/
def topName : Nat → Text
  | 0 => text "allReleases"
  | 1 => text "channelTargets"
  | 2 => text "currentCatalog"
  | 3 => text "recentReleases"
  | 4 => text "releaseTags"
  | _ => text "semver"

/-- The slots of the document, in the order of `topName`. -/
def topSlots (spec : Spec) : List (Option Text) :=
  [flagSlot spec.allReleases,
    spec.channelTargets.map channelValue,
    flagSlot spec.currentCatalog,
    spec.recentReleases.map recentValue,
    if spec.releaseTags.isEmpty then none else some (array spec.releaseTags),
    spec.semver.map semverValue]

/-- The member names of the document are distinct. -/
theorem topName_distinct : ∀ i, i < 6 → ∀ j, j < 6 → topName i = topName j → i = j := by
  decide

/-- The document is an object over its six slots. -/
theorem renderSpec_object (spec : Spec) : renderSpec spec = objectText topName (topSlots spec) := by
  obtain ⟨catalog, channels, recentTerm, tags, semverTerm, everything⟩ := spec
  rw [renderSpec, object_seq]
  rcases channels with _ | _ | names <;> rcases recentTerm with _ | ⟨count, pre⟩ <;>
    rcases semverTerm with _ | ⟨requirement, includes⟩ <;> cases catalog <;> cases everything <;>
    cases empty : tags.isEmpty <;>
    simp [empty, objectText, topSlots, flagSlot, slotList, member, topName, channelValue,
      recentValue, semverValue]

/-- A document whose SemVer requirement, if it has one, is as the parser
produces it: at least one conjunction, each with at least one comparator,
and only well-formed versions. -/
def Formed (spec : Spec) : Prop :=
  ∀ term, spec.semver = some term → Requirement.WF term.1

/-- The versions of a formed document's requirement are well formed: the
condition under which canonicalization preserves the selection. -/
theorem Formed.versions {spec : Spec} (formed : Formed spec) :
    ∀ term, spec.semver = some term → ∀ conjunction ∈ term.1,
      ∀ comparator ∈ conjunction, comparator.version.WF = true :=
  fun term held conjunction member => ((formed term held).2 conjunction member).2

/-- The canonical form of a formed document is formed. -/
theorem canonicalize_formed {spec : Spec} (formed : Formed spec) : Formed (canonicalize spec) := by
  intro term held
  simp only [canonicalize, Option.map_eq_some_iff] at held
  obtain ⟨source, original, built⟩ := held
  rw [← built]
  exact Requirement.canonical_wf (formed source original)

/-- The slots of two formed documents are aligned. -/
theorem top_aligned (a b : Spec) : Aligned (topSlots a) (topSlots b) := by
  refine ⟨flag_aligned _ _, ?_, flag_aligned _ _, ?_, ?_, ?_, trivial⟩
  · intro v w heldA heldB
    obtain ⟨x, _, builtA⟩ := Option.map_eq_some_iff.mp heldA
    obtain ⟨y, _, builtB⟩ := Option.map_eq_some_iff.mp heldB
    rw [← builtA, ← builtB, channelValue_object, channelValue_object]
    refine object_delimited channelName (channel_aligned x y) ?_
    cases x <;> exact channelName_distinct
  · intro v w heldA heldB
    obtain ⟨x, _, builtA⟩ := Option.map_eq_some_iff.mp heldA
    obtain ⟨y, _, builtB⟩ := Option.map_eq_some_iff.mp heldB
    rw [← builtA, ← builtB, recentValue_object, recentValue_object]
    exact object_delimited recentName (recent_aligned x y) recentName_distinct
  · intro v w heldA heldB
    split at heldA
    · simp at heldA
    · split at heldB
      · simp at heldB
      · simp only [Option.some.injEq] at heldA heldB
        rw [← heldA, ← heldB]
        exact array_delimited _ _
  · intro v w heldA heldB
    obtain ⟨x, _, builtA⟩ := Option.map_eq_some_iff.mp heldA
    obtain ⟨y, _, builtB⟩ := Option.map_eq_some_iff.mp heldB
    rw [← builtA, ← builtB, semverValue_object, semverValue_object]
    exact object_delimited semverName (semver_aligned x y) semverName_distinct

/-- Optional terms with the same slot are equal, when the term's value
determines the term. -/
theorem mapSlot_injective {α : Type} {value : α → Text} {a b : Option α}
    (injective : ∀ x y, a = some x → b = some y → value x = value y → x = y)
    (same : a.map value = b.map value) : a = b := by
  cases a with
  | none =>
    cases b with
    | none => rfl
    | some y => simp at same
  | some x =>
    cases b with
    | none => simp at same
    | some y =>
      simp only [Option.map_some, Option.some.injEq] at same
      rw [injective x y rfl rfl same]

/-- Lists of tags with the same slot are equal. -/
theorem tagsSlot_injective {a b : List Text}
    (same : (if a.isEmpty then none else some (array a))
      = (if b.isEmpty then none else some (array b))) : a = b := by
  cases a with
  | nil =>
    cases b with
    | nil => rfl
    | cons _ _ => simp at same
  | cons u us =>
    cases b with
    | nil => simp at same
    | cons w ws =>
      simp only [List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at same
      exact array_injective same

/-- Formed documents with the same JSON text are equal: the text determines
every flag, the channel-target term, the count, the tags, and the
requirement. -/
theorem renderSpec_injective {a b : Spec} (formedA : Formed a) (formedB : Formed b)
    (same : renderSpec a = renderSpec b) : a = b := by
  rw [renderSpec_object, renderSpec_object] at same
  have padded : objectText topName (topSlots a) ++ [] = objectText topName (topSlots b) ++ [] := by
    rw [List.append_nil, List.append_nil, same]
  obtain ⟨slots, _⟩ := object_prefix_free topName (top_aligned a b) topName_distinct padded
  obtain ⟨catalogA, channelsA, recentA, tagsA, semverA, everythingA⟩ := a
  obtain ⟨catalogB, channelsB, recentB, tagsB, semverB, everythingB⟩ := b
  simp only [topSlots, List.cons.injEq, and_true] at slots
  obtain ⟨everything, channels, catalog, recentTerm, tags, semverTerm⟩ := slots

  have sameChannels : channelsA = channelsB :=
    mapSlot_injective (fun x y _ _ equal =>
      (channel_prefix_free (r1 := []) (r2 := []) (by rw [equal])).1) channels
  have sameRecent : recentA = recentB :=
    mapSlot_injective (fun x y _ _ equal =>
      (recent_prefix_free (r1 := []) (r2 := []) (by rw [equal])).1) recentTerm
  have sameSemver : semverA = semverB :=
    mapSlot_injective (fun x y heldA heldB equal =>
      (semver_prefix_free (r1 := []) (r2 := []) (formedA x heldA) (formedB y heldB)
        (by rw [equal])).1) semverTerm

  rw [flagSlot_injective everything, flagSlot_injective catalog, sameChannels, sameRecent,
    tagsSlot_injective tags, sameSemver]

/-- Formed selectors with the same canonical text have the same canonical
document. The text the digest is computed over therefore identifies the
document; nothing about the rendering is left to assume. -/
theorem canonicalText_injective {a b : Spec} (formedA : Formed a) (formedB : Formed b)
    (same : canonicalText a = canonicalText b) : canonicalize a = canonicalize b :=
  renderSpec_injective (canonicalize_formed formedA) (canonicalize_formed formedB) same

/-- Equal digests mean equal selections, with the hash function as the only
assumption. `digest` is the function a subscription and a refresh record
(SHA-256 of the canonical text); `noCollision` says it does not collide on
these two texts. Then two formed selectors with the same digest select the
same set of roots from every registry on which both evaluate. -/
theorem same_digest_same_selection {δ : Type} (digest : Text → δ) (registry : Registry)
    {first second : Spec} (firstFormed : Formed first) (secondFormed : Formed second)
    (noCollision : digest (canonicalText first) = digest (canonicalText second) →
      canonicalText first = canonicalText second)
    (sameDigest : digest (canonicalText first) = digest (canonicalText second))
    {a b : List Root} (inFirst : evaluate registry first.terms = .ok a)
    (inSecond : evaluate registry second.terms = .ok b) : ∀ root, root ∈ a ↔ root ∈ b :=
  same_document_same_selection registry firstFormed.versions secondFormed.versions
    (canonicalText_injective firstFormed secondFormed (noCollision sameDigest)) inFirst inSecond

/-! ## Why the requirement must be the parser's output -/

/-- Without the rule that a conjunction has a comparator, the text does not
determine the document: the requirement with no conjunction, which matches
no version, and the requirement with one empty conjunction, which matches
every version, both spell as the empty text and render as the same
document. The parser produces neither, which is why `Formed` is required.
-/
theorem unformed_requirements_collide :
    renderSpec ⟨false, none, none, [], some ([], false), false⟩
        = renderSpec ⟨false, none, none, [], some ([[]], false), false⟩
      ∧ Requirement.satisfies [] ⟨[49], [48], [48], []⟩ = false
      ∧ Requirement.satisfies [[]] ⟨[49], [48], [48], []⟩ = true := by
  decide

end Hub.Retention.Selector
