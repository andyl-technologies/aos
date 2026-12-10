import Hub.Delivery.Utf8

/-!
# Unicode normalization of a path segment

After percent-decoding and UTF-8 decoding, a request path is normalized to
Unicode Normalization Form C so that a precomposed character and the same
character written as a base letter plus a combining mark name one route.
The composition tables are data from the Unicode Character Database. The
routing theorems do not depend on that data; they depend on three properties
of the normalizer, which this module states.

## Design

* **The normalizer is a parameter.** `Normalizer` wraps a function on one
  path segment. `Normalizer.Valid` is what the routing kernel needs from it:
  - `idem`: normalizing twice is normalizing once, so a canonical path is a
    fixed point;
  - `safe`: a routing-significant character in the output was already in
    the input, so normalization never manufactures a path separator, a
    percent sign, a query or fragment delimiter, a backslash, or a control
    character; and
  - `scalar`: scalar values go to scalar values, so the output can be
    encoded as UTF-8.
  Form C satisfies all three: it is idempotent, and no canonical
  decomposition or composition yields one of those ASCII characters.
* **Normalization is per segment.** The path is split at `/` first and each
  segment is normalized alone. For Form C this equals normalizing the whole
  path, because `/` is a starter that takes part in no composition; applying
  it per segment makes "a separator is never created or destroyed" hold by
  construction instead of by a property of the tables.
* **Two instances.** `Normalizer.identity` changes nothing and is the right
  choice for an endpoint that admits only ASCII paths. `Normalizer.latin`
  composes an ASCII letter followed by one of seven combining marks into its
  Latin-1 precomposed letter, the part of Form C composition whose results
  lie in Latin-1. The reference executable uses it so that the vectors can
  exercise composition. An implementation uses the complete Unicode tables;
  on text whose compositions lie in Latin-1 the two agree.

## Assumptions

The implementation's normalizer satisfies `Normalizer.Valid` and, on a
segment, agrees with whole-path Form C normalization.

## Theorems

* `identity_valid`: the identity normalizer is valid.
* `latin_valid`: the Latin-1 composing normalizer is valid.
* `latin_examples`: `e` plus a combining acute accent composes to `é`; an
  already composed letter and plain ASCII are unchanged.

Supporting lemmas:

* `latinTable_shape`: every table entry composes an ASCII base and a
  combining mark into a non-ASCII letter below the combining marks.
* `pair_spec`: the same, for a successful lookup.
* `compose_head`: the first character of a composition is the first input
  character or a composed letter.
* `compose_mem`: a character of a composition is an input character or a
  composed letter.
* `compose_idem`: composing twice is composing once.
-/

namespace Hub.Delivery

open Hub.Retention (Text)

/-- A character that route matching gives meaning to: `/`, `%`, `#`, `?`, a
backslash, or an ASCII control character. -/
def isStructural (c : Nat) : Bool :=
  c == 47 || c == 37 || c == 35 || c == 63 || c == 92 || decide (c < 32) || c == 127

/-- A normalizer of one path segment. -/
structure Normalizer where
  /-- The normalized form of a segment. -/
  apply : Text → Text

/-- What the routing kernel requires of a normalizer. -/
structure Normalizer.Valid (n : Normalizer) : Prop where
  /-- Normalizing a normalized segment changes nothing. -/
  idem : ∀ segment, n.apply (n.apply segment) = n.apply segment
  /-- A routing-significant character of the output was in the input. -/
  safe : ∀ segment c, c ∈ n.apply segment → isStructural c = true → c ∈ segment
  /-- Scalar values are normalized to scalar values. -/
  scalar : ∀ segment, (∀ c ∈ segment, isScalar c = true) →
    ∀ c ∈ n.apply segment, isScalar c = true

/-- The normalizer that changes nothing. -/
def Normalizer.identity : Normalizer :=
  ⟨fun segment => segment⟩

/-- The identity normalizer is valid. -/
theorem identity_valid : Normalizer.identity.Valid :=
  ⟨fun _ => rfl, fun _ _ member _ => member, fun _ scalars => scalars⟩

/-! ## Latin-1 composition -/

/-- Base letter, combining mark, and the Latin-1 letter they compose to. The
marks are grave `300`, acute `301`, circumflex `302`, tilde `303`, diaeresis
`308`, ring `30A`, and cedilla `327`. -/
def latinTable : List (Nat × Nat × Nat) :=
  [(65, 0x300, 0xC0), (65, 0x301, 0xC1), (65, 0x302, 0xC2), (65, 0x303, 0xC3), (65, 0x308, 0xC4),
    (65, 0x30A, 0xC5), (67, 0x327, 0xC7), (69, 0x300, 0xC8), (69, 0x301, 0xC9), (69, 0x302, 0xCA),
    (69, 0x308, 0xCB), (73, 0x300, 0xCC), (73, 0x301, 0xCD), (73, 0x302, 0xCE), (73, 0x308, 0xCF),
    (78, 0x303, 0xD1), (79, 0x300, 0xD2), (79, 0x301, 0xD3), (79, 0x302, 0xD4), (79, 0x303, 0xD5),
    (79, 0x308, 0xD6), (85, 0x300, 0xD9), (85, 0x301, 0xDA), (85, 0x302, 0xDB), (85, 0x308, 0xDC),
    (89, 0x301, 0xDD),
    (97, 0x300, 0xE0), (97, 0x301, 0xE1), (97, 0x302, 0xE2), (97, 0x303, 0xE3), (97, 0x308, 0xE4),
    (97, 0x30A, 0xE5), (99, 0x327, 0xE7), (101, 0x300, 0xE8), (101, 0x301, 0xE9),
    (101, 0x302, 0xEA), (101, 0x308, 0xEB), (105, 0x300, 0xEC), (105, 0x301, 0xED),
    (105, 0x302, 0xEE), (105, 0x308, 0xEF), (110, 0x303, 0xF1), (111, 0x300, 0xF2),
    (111, 0x301, 0xF3), (111, 0x302, 0xF4), (111, 0x303, 0xF5), (111, 0x308, 0xF6),
    (117, 0x300, 0xF9), (117, 0x301, 0xFA), (117, 0x302, 0xFB), (117, 0x308, 0xFC),
    (121, 0x301, 0xFD), (121, 0x308, 0xFF)]

/-- The letter a base and a mark compose to, if the table has one. -/
def pair (base mark : Nat) : Option Nat :=
  (latinTable.find? (fun entry => entry.1 == base && entry.2.1 == mark)).map (·.2.2)

/-- Composes each base letter with the mark that follows it, left to right.
A composed letter is not composed again. -/
def compose : Text → Text
  | [] => []
  | [c] => [c]
  | a :: b :: rest =>
    match pair a b with
    | some composed => composed :: compose rest
    | none => a :: compose (b :: rest)

/-- The normalizer that composes Latin-1 letters. -/
def Normalizer.latin : Normalizer :=
  ⟨compose⟩

/-- Every table entry composes an ASCII base and a combining mark into a
non-ASCII letter below the combining marks. -/
theorem latinTable_shape :
    latinTable.all (fun entry =>
      decide (entry.1 < 128) && decide (768 ≤ entry.2.1) && decide (128 ≤ entry.2.2)
        && decide (entry.2.2 < 768)) = true := by
  decide

/-- A successful lookup composes an ASCII base and a combining mark into a
non-ASCII letter below the combining marks. -/
theorem pair_spec {base mark composed : Nat} (found : pair base mark = some composed) :
    base < 128 ∧ 768 ≤ mark ∧ 128 ≤ composed ∧ composed < 768 := by
  simp only [pair, Option.map_eq_some_iff] at found
  obtain ⟨entry, located, result⟩ := found
  have member := List.mem_of_find?_eq_some located
  have matched := List.find?_some located
  have shape := List.all_eq_true.mp latinTable_shape entry member
  simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at shape matched
  rw [← matched.1, ← matched.2, ← result]
  omega

/-- The first character of a composition is the first input character or a
composed letter. -/
theorem compose_head {a first : Nat} {rest tail : Text}
    (shape : compose (a :: rest) = first :: tail) : first = a ∨ (128 ≤ first ∧ first < 768) := by
  cases rest with
  | nil =>
    simp only [compose, List.cons.injEq] at shape
    exact .inl shape.1.symm
  | cons b more =>
    simp only [compose] at shape
    split at shape
    · rename_i composed found
      simp only [List.cons.injEq] at shape
      have facts := pair_spec found
      exact .inr (by omega)
    · simp only [List.cons.injEq] at shape
      exact .inl shape.1.symm

/-- A character of a composition is an input character or a composed
letter. -/
theorem compose_mem {c : Nat} : ∀ {value : Text}, c ∈ compose value →
    c ∈ value ∨ (128 ≤ c ∧ c < 768)
  | [], member => by simp [compose] at member
  | [_], member => .inl (by simpa [compose] using member)
  | a :: b :: rest, member => by
    simp only [compose] at member
    split at member
    · rename_i composed found
      rcases List.mem_cons.mp member with same | inside
      · have facts := pair_spec found
        exact .inr (by omega)
      · rcases compose_mem inside with original | made
        · exact .inl (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ original))
        · exact .inr made
    · rcases List.mem_cons.mp member with same | inside
      · exact .inl (by simp [same])
      · rcases compose_mem inside with original | made
        · exact .inl (List.mem_cons_of_mem _ original)
        · exact .inr made

/-- Composing twice is composing once: a composed letter is neither a base
nor a mark, so nothing new composes. -/
theorem compose_idem : ∀ value : Text, compose (compose value) = compose value
  | [] => rfl
  | [_] => rfl
  | a :: b :: rest => by
    simp only [compose]
    split
    · rename_i composed found
      have facts := pair_spec found
      have tail := compose_idem rest
      cases shape : compose rest with
      | nil => rfl
      | cons first more =>
        rw [shape] at tail
        have noPair : pair composed first = none := by
          cases lookup : pair composed first with
          | none => rfl
          | some other => have bad := pair_spec lookup; omega
        simp only [compose, noPair, tail]
    · rename_i notFound
      have tail := compose_idem (b :: rest)
      cases shape : compose (b :: rest) with
      | nil =>
        cases rest with
        | nil => simp [compose] at shape
        | cons d more =>
          simp only [compose] at shape
          split at shape <;> simp at shape
      | cons first more =>
        rw [shape] at tail
        have noPair : pair a first = none := by
          rcases compose_head shape with same | made
          · rw [same]; exact notFound
          · cases lookup : pair a first with
            | none => rfl
            | some other => have bad := pair_spec lookup; omega
        simp only [compose, noPair, tail]

/-- The Latin-1 composing normalizer is valid. -/
theorem latin_valid : Normalizer.latin.Valid := by
  refine ⟨compose_idem, ?_, ?_⟩
  · intro segment c member structural
    rcases compose_mem member with original | made
    · exact original
    · simp only [isStructural, Bool.or_eq_true, beq_iff_eq, decide_eq_true_eq] at structural
      omega
  · intro segment scalars c member
    rcases compose_mem (c := c) member with original | made
    · exact scalars c original
    · simp only [isScalar, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq]
      omega

/-- `e` followed by a combining acute accent composes to `é`; an already
composed `é`, plain ASCII, and a mark with no base are unchanged. -/
theorem latin_examples :
    compose [99, 97, 102, 101, 0x301] = [99, 97, 102, 0xE9] ∧
      compose [99, 97, 102, 0xE9] = [99, 97, 102, 0xE9] ∧
      compose [110, 97, 114] = [110, 97, 114] ∧ compose [0x301, 97] = [0x301, 97] ∧
      compose [47, 0x301] = [47, 0x301] := by
  decide

end Hub.Delivery
