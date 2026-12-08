import Hub.Delivery.Endpoint

/-!
# IPv6 literals: the canonical text names one address

`Hub.Delivery.Endpoint` renders the eight groups of an IPv6 host in the
shortest standard form and parses a bracketed literal back into eight
groups. This module proves that the two agree on every address: the text
`renderV6` writes is read by `parseV6` as the same eight groups
(`parseV6_renderV6`), and so a valid IPv6 host parses from its own canonical
text (`parseHost_ipv6`). It also proves that the text is the form the
address-text standard (RFC 5952) recommends, which is what makes it the one
spelling an operator, a certificate, and a client all arrive at.

## Design

* **Lower-case hexadecimal without leading zeros.** `renderGroup` writes one
  to four digits; a zero group is the single digit `0`. `parseGroup` reads
  them back (`parseGroup_renderGroup`).
* **The longest run of zero groups is compressed, and only a run of two or
  more.** `longestRun` scans the start positions from left to right and
  keeps a strictly longer run only, so it returns a run of zero groups
  (`longestRun_zero`) that no other run exceeds (`longestRun_longest`) and
  that no run further left equals (`longestRun_leftmost`). A single zero
  group is written `0`, never `::`.
* **`::` appears at most once and never by accident.** Each group's text is
  non-empty and has no colon, so the groups joined by single colons contain
  no two adjacent colons (`splitDouble_join`); the only `::` in the text is
  the one the compression wrote (`splitDouble_join_append`). The parser
  therefore splits the text exactly where the renderer joined it.
* **The compressed groups are restored as zeros.** The parser fills the gap
  with as many zero groups as are missing from eight. Because the groups
  the renderer dropped were all zero (`zeroRun_prefix`), that restores the
  address.
* **No dotted tail.** The renderer never writes the last 32 bits as a
  dotted IPv4 address; the canonical text contains no dot, so the parser's
  dotted-tail rule does not fire on it.

## What an implementer must do

Render an IPv6 host with `renderV6` wherever its text is needed: in the
canonical origin, in a redirect target, and in the authority a client is
told to use. Do not use a library formatter that writes IPv4-compatible or
other addresses with a dotted tail, or that picks a different run to
compress.

## Theorems

* `parseV6_renderV6`: eight groups below 65536 are read back from their
  canonical text.
* `parseHost_ipv6`: a valid IPv6 host parses from its canonical text.
* `longestRun_zero`: the run `longestRun` returns consists of zero groups.
* `longestRun_longest`: no run of zero groups is longer than it.
* `longestRun_leftmost`: every run starting further left is strictly
  shorter.
* `renderV6_chars`: the canonical text consists of lower-case hexadecimal
  digits and colons.

Supporting lemmas:

* `hexValue_hexDigit`, `hexDigit_hex`: a hexadecimal digit reads back as its
  value and is a hexadecimal character.
* `renderGroup_hex`, `renderGroup_ne_nil`, `renderGroup_clean`,
  `parseGroup_renderGroup`, `parseAll_renderGroup`: a group's text is one to
  four hexadecimal digits that read back as the group.
* `hex_lower`, `hex_not_mark`: a hexadecimal character is unchanged by
  lower-casing and is none of the characters that delimit an authority.
* `splitDouble_clean`, `splitDouble_append`, `splitDouble_step`,
  `splitDouble_join`, `splitDouble_join_append`: where the first `::` of a
  text is.
* `parseGroups_render`: a colon-joined run of groups reads back.
* `zeroRun_le_length`, `zeroRun_prefix`: a run of zero groups is a prefix of
  zeros.
* `scan_succ`, `scan_spec`: the invariant of the left-to-right scan.
-/

namespace Hub.Delivery.Endpoint

open Hub.Retention (Text splitOn join splitOn_join mem_join join_ne_nil join_consHead)

/-! ## Hexadecimal groups -/

/-- A lower-case hexadecimal digit character. -/
def isHexChar (c : Nat) : Bool :=
  (decide (48 ≤ c) && decide (c ≤ 57)) || (decide (97 ≤ c) && decide (c ≤ 102))

/-- A hexadecimal digit reads back as its value. -/
theorem hexValue_hexDigit {d : Nat} (bound : d < 16) : hexValue (hexDigit d) = some d := by
  by_cases small : d < 10
  · have digit : 48 ≤ 48 + d ∧ 48 + d ≤ 57 := by omega
    simp only [hexDigit, small, ↓reduceIte, hexValue, digit, and_self, Option.some.injEq]
    omega
  · have notDigit : ¬ (48 ≤ 87 + d ∧ 87 + d ≤ 57) := by omega
    have letter : 97 ≤ 87 + d ∧ 87 + d ≤ 102 := by omega
    simp only [hexDigit, small, ↓reduceIte, hexValue, notDigit, letter, and_self,
      Option.some.injEq]
    omega

/-- A hexadecimal digit is a hexadecimal character. -/
theorem hexDigit_hex {d : Nat} (bound : d < 16) : isHexChar (hexDigit d) = true := by
  by_cases small : d < 10 <;> simp [isHexChar, hexDigit, small] <;> omega

/-- A group's text consists of hexadecimal characters. -/
theorem renderGroup_hex {g : Nat} (bound : g < 65536) :
    ∀ c ∈ renderGroup g, isHexChar c = true := by
  intro c member
  simp only [renderGroup] at member
  split at member
  · simp only [List.mem_singleton] at member
    rw [member]; exact hexDigit_hex (by omega)
  · split at member
    · simp only [List.mem_cons, List.not_mem_nil, or_false] at member
      rcases member with rfl | rfl <;> exact hexDigit_hex (by omega)
    · split at member
      · simp only [List.mem_cons, List.not_mem_nil, or_false] at member
        rcases member with rfl | rfl | rfl <;> exact hexDigit_hex (by omega)
      · simp only [List.mem_cons, List.not_mem_nil, or_false] at member
        rcases member with rfl | rfl | rfl | rfl <;> exact hexDigit_hex (by omega)

/-- A group's text is never empty: a zero group is the digit `0`. -/
theorem renderGroup_ne_nil (g : Nat) : renderGroup g ≠ [] := by
  simp only [renderGroup]
  split
  · simp
  · split
    · simp
    · split <;> simp

/-- A hexadecimal character is unchanged by lower-casing. -/
theorem hex_lower {c : Nat} (hex : isHexChar c = true) : lower c = c := by
  simp only [isHexChar, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at hex
  simp only [lower]
  split <;> omega

/-- A hexadecimal character is not a colon, a dot, a bracket, or any of the
characters that end or qualify an authority (`#`, `%`, `/`, `?`, `@`). -/
theorem hex_not_mark {c : Nat} (hex : isHexChar c = true) :
    c ≠ 58 ∧ c ≠ 46 ∧ c ≠ 91 ∧ c ≠ 93 ∧ c ≠ 35 ∧ c ≠ 37 ∧ c ≠ 47 ∧ c ≠ 63 ∧ c ≠ 64 := by
  simp only [isHexChar, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at hex
  omega

/-- A group's text contains no colon and no dot. -/
theorem renderGroup_clean {g : Nat} (bound : g < 65536) :
    (58 : Nat) ∉ renderGroup g ∧ (46 : Nat) ∉ renderGroup g :=
  ⟨fun member => (hex_not_mark (renderGroup_hex bound 58 member)).1 rfl,
    fun member => (hex_not_mark (renderGroup_hex bound 46 member)).2.1 rfl⟩

/-- A group below 65536 reads back from its text. -/
theorem parseGroup_renderGroup {g : Nat} (bound : g < 65536) :
    parseGroup (renderGroup g) = some g := by
  have units := hexValue_hexDigit (show g % 16 < 16 by omega)
  simp only [renderGroup]
  split
  · have whole := hexValue_hexDigit (show g < 16 by omega)
    simp [parseGroup, whole]
  · split
    · have high := hexValue_hexDigit (show g / 16 < 16 by omega)
      simp only [parseGroup, List.isEmpty_cons, List.length_cons, List.length_nil,
        Bool.false_or, decide_eq_true_eq, List.foldl, high, units]
      simp only [show ¬ (4 < 0 + 1 + 1) by omega, ↓reduceIte, Option.some.injEq]
      omega
    · split
      · have high := hexValue_hexDigit (show g / 256 < 16 by omega)
        have middle := hexValue_hexDigit (show g / 16 % 16 < 16 by omega)
        simp only [parseGroup, List.isEmpty_cons, List.length_cons, List.length_nil,
          Bool.false_or, decide_eq_true_eq, List.foldl, high, middle, units]
        simp only [show ¬ (4 < 0 + 1 + 1 + 1) by omega, ↓reduceIte, Option.some.injEq]
        omega
      · have top := hexValue_hexDigit (show g / 4096 % 16 < 16 by omega)
        have high := hexValue_hexDigit (show g / 256 % 16 < 16 by omega)
        have middle := hexValue_hexDigit (show g / 16 % 16 < 16 by omega)
        simp only [parseGroup, List.isEmpty_cons, List.length_cons, List.length_nil,
          Bool.false_or, decide_eq_true_eq, List.foldl, top, high, middle, units]
        simp only [show ¬ (4 < 0 + 1 + 1 + 1 + 1) by omega, ↓reduceIte, Option.some.injEq]
        omega

/-- A list of groups below 65536 reads back from the list of their texts. -/
theorem parseAll_renderGroup : ∀ {groups : List Nat}, (∀ g ∈ groups, g < 65536) →
    parseAll parseGroup (groups.map renderGroup) = some groups
  | [], _ => rfl
  | g :: rest, small => by
    have tail := parseAll_renderGroup (groups := rest)
      (fun other member => small other (List.mem_cons_of_mem _ member))
    simp only [List.map_cons, parseAll, parseGroup_renderGroup (small g (by simp)), tail]

/-! ## Where the first `::` is -/

/-- A text without a colon has no `::`. -/
theorem splitDouble_clean : ∀ {piece : Text}, 58 ∉ piece → splitDouble piece = (piece, none)
  | [], _ => rfl
  | [_], _ => rfl
  | a :: b :: rest, clean => by
    have tail := splitDouble_clean (piece := b :: rest)
      (fun member => clean (List.mem_cons_of_mem _ member))
    have differs : a ≠ 58 := fun same => clean (by simp [same])
    simp only [splitDouble, differs, false_and, ↓reduceIte, tail]

/-- A colon-free text followed by `::` is split there. -/
theorem splitDouble_append (after : Text) : ∀ {piece : Text}, 58 ∉ piece →
    splitDouble (piece ++ 58 :: 58 :: after) = (piece, some after)
  | [], _ => by simp [splitDouble]
  | [a], clean => by
    have differs : a ≠ 58 := fun same => clean (by simp [same])
    simp [splitDouble, differs]
  | a :: b :: rest, clean => by
    have tail : splitDouble (b :: (rest ++ 58 :: 58 :: after)) = (b :: rest, some after) :=
      splitDouble_append after (piece := b :: rest)
        (fun member => clean (List.mem_cons_of_mem _ member))
    have differs : a ≠ 58 := fun same => clean (by simp [same])
    simp only [List.cons_append, splitDouble, differs, false_and, ↓reduceIte, tail]

/-- A colon-free text, one colon, and a character other than a colon: the
search for `::` continues after the colon. -/
theorem splitDouble_step (c : Nat) (after : Text) (differs : c ≠ 58) : ∀ {piece : Text},
    58 ∉ piece → splitDouble (piece ++ 58 :: c :: after) =
      (piece ++ 58 :: (splitDouble (c :: after)).1, (splitDouble (c :: after)).2)
  | [], _ => by simp [splitDouble, differs]
  | [a], clean => by
    have first : a ≠ 58 := fun same => clean (by simp [same])
    simp [splitDouble, differs, first]
  | a :: b :: rest, clean => by
    have tail : splitDouble (b :: (rest ++ 58 :: c :: after)) =
        (b :: (rest ++ 58 :: (splitDouble (c :: after)).1), (splitDouble (c :: after)).2) :=
      splitDouble_step c after differs (piece := b :: rest)
        (fun member => clean (List.mem_cons_of_mem _ member))
    have first : a ≠ 58 := fun same => clean (by simp [same])
    simp only [List.cons_append, splitDouble, first, false_and, ↓reduceIte, tail]

/-- Non-empty colon-free pieces joined by single colons contain no `::`. -/
theorem splitDouble_join : ∀ {pieces : List Text}, (∀ piece ∈ pieces, 58 ∉ piece) →
    (∀ piece ∈ pieces, piece ≠ []) → splitDouble (join [58] pieces) = (join [58] pieces, none)
  | [], _, _ => rfl
  | [piece], clean, _ => splitDouble_clean (clean piece (by simp))
  | piece :: [] :: rest, _, full => absurd rfl (full [] (by simp))
  | piece :: (c :: next) :: rest, clean, full => by
    have differs : c ≠ 58 := fun same => clean (c :: next) (by simp) (by simp [same])
    have shape : join [58] ((c :: next) :: rest) = c :: join [58] (next :: rest) :=
      join_consHead [58] c (pieces := next :: rest) (by simp)
    have tail := splitDouble_join (pieces := (c :: next) :: rest)
      (fun other member => clean other (List.mem_cons_of_mem _ member))
      (fun other member => full other (List.mem_cons_of_mem _ member))
    rw [shape] at tail
    simp only [join, shape, List.append_assoc, List.singleton_append]
    rw [splitDouble_step c _ differs (clean piece (by simp)), tail]

/-- Non-empty colon-free pieces joined by single colons and followed by `::`
are split at that `::`. -/
theorem splitDouble_join_append (after : Text) : ∀ {pieces : List Text},
    (∀ piece ∈ pieces, 58 ∉ piece) → (∀ piece ∈ pieces, piece ≠ []) →
    splitDouble (join [58] pieces ++ 58 :: 58 :: after) = (join [58] pieces, some after)
  | [], _, _ => by simp [join, splitDouble]
  | [piece], clean, _ => splitDouble_append after (clean piece (by simp))
  | piece :: [] :: rest, _, full => absurd rfl (full [] (by simp))
  | piece :: (c :: next) :: rest, clean, full => by
    have differs : c ≠ 58 := fun same => clean (c :: next) (by simp) (by simp [same])
    have shape : join [58] ((c :: next) :: rest) = c :: join [58] (next :: rest) :=
      join_consHead [58] c (pieces := next :: rest) (by simp)
    have tail := splitDouble_join_append after (pieces := (c :: next) :: rest)
      (fun other member => clean other (List.mem_cons_of_mem _ member))
      (fun other member => full other (List.mem_cons_of_mem _ member))
    rw [shape, List.cons_append] at tail
    simp only [join, shape, List.append_assoc, List.cons_append, List.nil_append]
    rw [splitDouble_step c _ differs (clean piece (by simp)), tail]

/-! ## A colon-joined run of groups -/

/-- A run of groups below 65536, joined by single colons, reads back. The
rendered text has no dot, so the dotted-tail rule never applies. -/
theorem parseGroups_render (tail : Bool) {groups : List Nat} (small : ∀ g ∈ groups, g < 65536) :
    parseGroups tail (join [58] (groups.map renderGroup)) = some groups := by
  cases groups with
  | nil => simp [parseGroups, join]
  | cons g rest =>
    have filled : (join [58] ((g :: rest).map renderGroup)).isEmpty = false := by
      have nonEmpty := join_ne_nil [58] (rest.map renderGroup) (renderGroup_ne_nil g)
      simpa using nonEmpty
    have pieces : splitOn 58 (join [58] ((g :: rest).map renderGroup))
        = (g :: rest).map renderGroup :=
      splitOn_join 58 (by simp) (by
        intro piece member
        obtain ⟨group, listed, spelled⟩ := List.mem_map.mp member
        rw [← spelled]
        exact (renderGroup_clean (small group listed)).1)
    cases final : ((g :: rest).map renderGroup).getLast? with
    | none => simp at final
    | some last =>
      have noDot : last.contains 46 = false := by
        obtain ⟨group, listed, spelled⟩ := List.mem_map.mp (List.mem_of_getLast? final)
        have clean := (renderGroup_clean (small group listed)).2
        rw [spelled] at clean
        simpa using clean
      simp only [parseGroups, filled, Bool.false_eq_true, ↓reduceIte, pieces, final, noDot,
        Bool.and_false, parseAll_renderGroup small]

/-! ## The longest run of zero groups -/

/-- A run of zero groups is no longer than the list. -/
theorem zeroRun_le_length (groups : List Nat) : zeroRun groups ≤ groups.length := by
  induction groups with
  | nil => simp [zeroRun]
  | cons g rest ih =>
    simp only [zeroRun, List.takeWhile] at ih ⊢
    split <;> simp only [List.length_cons, List.length_nil] <;> omega

/-- The first `zeroRun` groups are zero: a list is that many zeros followed
by the rest. -/
theorem zeroRun_prefix : ∀ {count : Nat} {groups : List Nat}, count ≤ zeroRun groups →
    groups = List.replicate count 0 ++ groups.drop count
  | 0, _, _ => by simp
  | count + 1, [], within => by simp [zeroRun] at within
  | count + 1, g :: rest, within => by
    by_cases zero : g = 0
    · have shorter : count ≤ zeroRun rest := by
        simp only [zeroRun, zero, List.takeWhile, beq_self_eq_true, List.length_cons] at within
        simp only [zeroRun]
        omega
      have tail := zeroRun_prefix shorter
      simp only [List.replicate_succ, List.drop_succ_cons, List.cons_append, zero,
        List.cons.injEq, true_and]
      exact tail
    · have none : (g == 0) = false := by simpa using zero
      simp [zeroRun, List.takeWhile, none] at within

/-- The scan `longestRun` performs, stopped after the first `count` start
positions. -/
def scan (groups : List Nat) (count : Nat) : Nat × Nat :=
  (List.range count).foldl (fun best start =>
    if best.2 < zeroRun (groups.drop start) then (start, zeroRun (groups.drop start)) else best)
    (0, 0)

/-- One more start position: the run there replaces the best one only when
it is strictly longer. -/
theorem scan_succ (groups : List Nat) (count : Nat) :
    scan groups (count + 1) =
      if (scan groups count).2 < zeroRun (groups.drop count)
      then (count, zeroRun (groups.drop count)) else scan groups count := by
  unfold scan
  rw [List.range_succ, List.foldl_append]
  rfl

/-- What the scan holds after `count` start positions: a run that really is
there, that no examined run exceeds, and that every run to its left is
strictly shorter than. -/
theorem scan_spec (groups : List Nat) : ∀ count : Nat,
    (scan groups count).2 ≤ zeroRun (groups.drop (scan groups count).1)
      ∧ (∀ start, start < count → zeroRun (groups.drop start) ≤ (scan groups count).2)
      ∧ (∀ start, start < (scan groups count).1 →
          zeroRun (groups.drop start) < (scan groups count).2)
      ∧ (scan groups count).1 ≤ count
  | 0 => by simp [scan]
  | count + 1 => by
    obtain ⟨present, longest, leftmost, within⟩ := scan_spec groups count
    rw [scan_succ]
    split
    · rename_i longer
      refine ⟨Nat.le_refl _, ?_, ?_, Nat.le_succ _⟩
      · intro start early
        by_cases last : start = count
        · rw [last]; exact Nat.le_refl _
        · exact Nat.le_of_lt (Nat.lt_of_le_of_lt (longest start (by omega)) longer)
      · intro start early
        exact Nat.lt_of_le_of_lt (longest start early) longer
    · rename_i notLonger
      refine ⟨present, ?_, leftmost, by omega⟩
      intro start early
      by_cases last : start = count
      · rw [last]; omega
      · exact longest start (by omega)

/-- The run `longestRun` returns consists of zero groups: the groups are
the ones before it, that many zeros, and the ones after it. -/
theorem longestRun_zero (groups : List Nat) :
    groups = groups.take (longestRun groups).1 ++ (List.replicate (longestRun groups).2 0
      ++ groups.drop ((longestRun groups).1 + (longestRun groups).2)) := by
  have run : longestRun groups = scan groups groups.length := rfl
  have present := (scan_spec groups groups.length).1
  have zeros := zeroRun_prefix present
  rw [List.drop_drop] at zeros
  rw [run, ← zeros]
  exact (List.take_append_drop _ _).symm

/-- No run of zero groups, wherever it starts, is longer than the one
`longestRun` returns. -/
theorem longestRun_longest (groups : List Nat) (start : Nat) :
    zeroRun (groups.drop start) ≤ (longestRun groups).2 := by
  by_cases inside : start < groups.length
  · exact (scan_spec groups groups.length).2.1 start inside
  · have empty : groups.drop start = [] := List.drop_eq_nil_of_le (by omega)
    simp [empty, zeroRun]

/-- Every run that starts to the left of the one `longestRun` returns is
strictly shorter, so on a tie the leftmost run is the one compressed. -/
theorem longestRun_leftmost (groups : List Nat) {start : Nat}
    (left : start < (longestRun groups).1) :
    zeroRun (groups.drop start) < (longestRun groups).2 :=
  (scan_spec groups groups.length).2.2.1 start left

/-! ## The round trip -/

/-- The canonical text of eight groups consists of lower-case hexadecimal
digits and colons. -/
theorem renderV6_chars {groups : List Nat} (small : ∀ g ∈ groups, g < 65536) :
    ∀ c ∈ renderV6 groups, isHexChar c = true ∨ c = 58 := by
  have joined : ∀ part : List Nat, (∀ g ∈ part, g < 65536) →
      ∀ c ∈ join [58] (part.map renderGroup), isHexChar c = true ∨ c = 58 := by
    intro part bounded c member
    rcases mem_join member with inSep | ⟨piece, listed, inside⟩
    · exact .inr (by simpa using inSep)
    · obtain ⟨group, isGroup, spelled⟩ := List.mem_map.mp listed
      rw [← spelled] at inside
      exact .inl (renderGroup_hex (bounded group isGroup) c inside)
  intro c member
  simp only [renderV6] at member
  split at member
  · exact joined groups small c member
  · simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at member
    rcases member with (inLeft | colon) | inRight
    · exact joined _ (fun g listed => small g (List.mem_of_mem_take listed)) c inLeft
    · exact .inr (by omega)
    · exact joined _ (fun g listed => small g (List.mem_of_mem_drop listed)) c inRight

/-- Eight groups below 65536 are read back from their canonical text: the
parser splits at the one `::` the renderer wrote and restores the compressed
groups as zeros. -/
theorem parseV6_renderV6 {groups : List Nat} (count : groups.length = 8)
    (small : ∀ g ∈ groups, g < 65536) : parseV6 (renderV6 groups) = some groups := by
  have piecesClean : ∀ part : List Nat, (∀ g ∈ part, g < 65536) →
      (∀ piece ∈ part.map renderGroup, 58 ∉ piece)
        ∧ (∀ piece ∈ part.map renderGroup, piece ≠ []) := by
    intro part bounded
    refine ⟨?_, ?_⟩
    · intro piece member
      obtain ⟨group, listed, spelled⟩ := List.mem_map.mp member
      rw [← spelled]
      exact (renderGroup_clean (bounded group listed)).1
    · intro piece member
      obtain ⟨group, _, spelled⟩ := List.mem_map.mp member
      rw [← spelled]
      exact renderGroup_ne_nil group
  have whole := longestRun_zero groups
  have present := (scan_spec groups groups.length).1
  have fits := zeroRun_le_length (groups.drop (longestRun groups).1)
  have run : scan groups groups.length = longestRun groups := rfl
  rw [run] at present
  simp only [renderV6]
  generalize longestRun groups = best at whole present fits ⊢
  obtain ⟨start, length⟩ := best
  dsimp only at whole present fits ⊢
  simp only [List.length_drop, count] at fits
  split
  · -- No run worth compressing: eight groups joined by single colons.
    have parts := piecesClean groups small
    simp only [parseV6, splitDouble_join parts.1 parts.2, parseGroups_render true small, count,
      ↓reduceIte]
  · -- A compressed run: the groups before it, `::`, the groups after it.
    rename_i compressed
    have leftSmall : ∀ g ∈ groups.take start, g < 65536 :=
      fun g listed => small g (List.mem_of_mem_take listed)
    have rightSmall : ∀ g ∈ groups.drop (start + length), g < 65536 :=
      fun g listed => small g (List.mem_of_mem_drop listed)
    have leftParts := piecesClean _ leftSmall
    have rightParts := piecesClean _ rightSmall
    have shape : join [58] ((groups.take start).map renderGroup) ++ [58, 58]
          ++ join [58] ((groups.drop (start + length)).map renderGroup)
        = join [58] ((groups.take start).map renderGroup)
          ++ 58 :: 58 :: join [58] ((groups.drop (start + length)).map renderGroup) := by
      simp
    have gap : 8 - ((groups.take start).length + (groups.drop (start + length)).length)
        = length := by
      simp only [List.length_take, List.length_drop, count]
      omega
    have short : (groups.take start).length + (groups.drop (start + length)).length ≤ 7 := by
      simp only [List.length_take, List.length_drop, count]
      omega
    simp only [shape, parseV6, splitDouble_join_append _ leftParts.1 leftParts.2,
      splitDouble_join rightParts.1 rightParts.2, Option.isSome_none, Bool.false_eq_true,
      ↓reduceIte, parseGroups_render false leftSmall, parseGroups_render true rightSmall,
      short, gap, Option.some.injEq, List.append_assoc]
    exact whole.symm

/-- A valid IPv6 host parses from its canonical text. This is the text
between the brackets; `splitHostPort` removes the brackets first. -/
theorem parseHost_ipv6 {groups : List Nat} (valid : (Host.ipv6 groups).valid = true) :
    parseHost true (renderV6 groups) = .ok (.ipv6 groups) := by
  have parts := valid
  simp only [Host.valid, Bool.and_eq_true, beq_iff_eq, List.all_eq_true, decide_eq_true_eq,
    Bool.not_eq_true'] at parts
  obtain ⟨⟨count, small⟩, notMapped⟩ := parts
  have same : (renderV6 groups).map lower = renderV6 groups := by
    have fixed : ∀ c ∈ renderV6 groups, lower c = c := by
      intro c member
      rcases renderV6_chars small c member with hex | colon
      · exact hex_lower hex
      · rw [colon]; rfl
    exact (List.map_congr_left fixed).trans (List.map_id _)
  simp only [parseHost, ↓reduceIte, same, parseV6_renderV6 count small, notMapped,
    Bool.false_eq_true, valid]

end Hub.Delivery.Endpoint
