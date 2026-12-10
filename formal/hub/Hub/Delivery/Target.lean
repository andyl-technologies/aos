import Hub.Delivery.Normalize
import Hub.Delivery.Route

/-!
# Request-target decoding

The route matcher of `Hub.Delivery.Route` works on a canonical path: a list
of segments. This module is the step before it. It takes the request target
exactly as it arrived on the wire, as bytes, and either produces the one
canonical path those bytes name or refuses the request. The native server,
the Worker, and a declared layer-7 ingress all run it before any framework
decodes the path, so no two of them can disagree about which route a request
belongs to.

## Design

* **Decode once, in a fixed order.** `decodeTarget` refuses a fragment and
  drops the query; then `decodePath` checks the leading slash and the
  trailing slash on the raw bytes, removes percent escapes (`unescape`),
  decodes strict UTF-8, splits at `/`, normalizes each segment, and checks
  the segments. Nothing is decoded twice.
* **A percent escape may stand only for a non-ASCII byte.** `%2F`, `%2E`,
  `%5C`, `%00`, and `%25` are refused (`encodedAscii`), so a slash, a dot, a
  backslash, a NUL, or a percent sign has exactly one spelling: itself. A
  literal `%` always begins an escape, so `%252F` is refused at its first
  three bytes and there is nothing left to decode a second time. A truncated
  or non-hexadecimal escape is refused.
* **A literal backslash or control character is refused**, as is a byte
  sequence that is not the shortest UTF-8 encoding of scalar values
  (`Hub.Delivery.Utf8`). The overlong slash `%C0%AF` is therefore invalid
  UTF-8, not a second spelling of `/`.
* **Segments are checked after normalization.** An empty segment and a `.`
  or `..` segment are refused. Since no escape and no normalization can
  produce a separator or a dot from something else (`decodePath_segments`),
  the segments the matcher sees are the segments every later consumer sees.
* **The canonical spelling.** `canonicalBytes` renders a path as the UTF-8
  encoding of its segments joined by `/`, with no escapes. It decodes to the
  same path (`decodePath_canonical`, `decodeTarget_canonical`): decoding is
  idempotent on its own output, and a stored route base that was accepted
  once is accepted again unchanged.
* **Containment.** A matched route's base followed by the relative path is
  the request path. `resolveUnder` interprets a relative path the way a file
  system or an origin would, with `..` removing a segment; because a decoded
  path has no dot segment, resolution never leaves the base
  (`matched_contained`).

## What an implementer must do

Run `decodeTarget` on the raw request-target bytes before any other
decoding, with a normalizer that satisfies `Normalizer.Valid`. Pass the
result to `Route.matchRoute`. Hand the origin the canonical segments, never
the client's spelling. Store route bases in `canonicalBytes` form.

## Assumptions

The normalizer is valid (`Normalizer.Valid`); see `Hub.Delivery.Normalize`.
Input elements are bytes; a larger value is refused as invalid UTF-8 or
passes through as a scalar value below 128 only if it is one.

## Theorems

* `unescape_clean`: bytes without `%` and without unsafe characters are
  unchanged by unescaping.
* `unescape_ascii`: an ASCII byte of unescaped output is a literal input
  byte that is neither `%` nor unsafe.
* `decodePath_segments`: every segment of a decoded path is non-empty, is
  not a dot segment, consists of scalar values, and contains no separator,
  percent sign, backslash, or control character.
* `decodePath_canonical`: the canonical spelling of a decoded path decodes
  to the same path.
* `decodeTarget_segments`: the same segment facts for a whole target, plus
  no `?` and no `#`.
* `decodeTarget_canonical`: decoding a target is idempotent on its own
  canonical output.
* `resolveUnder_clean`: resolving a relative path without dot segments
  appends it to the base.
* `matched_contained`: for an accepted target that matches a route, the
  request path is the route's base followed by the relative path, and
  resolving the relative path under the base stays under the base.
* `same_path_same_route`: two spellings that decode to the same path match
  the same route.
* `spelling_matches_canonical`: every accepted spelling matches the route
  its canonical spelling matches.
* `decode_examples`: two spellings of one path decode to it; the root.
* `refused_shapes`, `refused_escapes`: each documented rejection, with its
  reason.
* `Lenient.traversal_escapes`: a decoder that checks dot segments before
  decoding escapes, and decodes ASCII escapes, lets `%2e%2e` leave the
  matched route's base.
* `Lenient.encoded_slash_confuses`: the same decoder gives one segment that
  a later consumer splits into two, so the matcher and the origin disagree
  on the path.

Supporting lemmas:

* `splitOn_no_sep`, `mem_of_mem_splitOn`: the pieces of a split do not
  contain the separator and consist of characters of the text.
* `splitFirst_fst_no_sep`, `mem_of_mem_splitFirst`: the same for the part
  before the first separator.
* `mem_prepend`: the bytes of a prepended result.
* `canonicalize_shape`: what an accepted canonicalization says about its
  input and output.
* `decodePath_shape`: the stages an accepted raw path went through.
* `join_last`: a join of non-empty pieces ends in a character of its last
  piece.
* `walk_clean`: the resolution walk on a relative path without dot
  segments.
-/

namespace Hub.Delivery.Target

open Hub.Retention (Text text splitOn splitFirst join splitOn_join mem_join join_ne_nil
  splitFirst_clean)
open Route (Path PathError renderPath)

/-! ## Errors -/

/-- Why a raw request target is refused. -/
inductive DecodeError where
  /-- A reason shared with canonical path parsing: not absolute, a fragment,
  a trailing slash, an unsafe literal, an empty segment, or a dot segment. -/
  | path (reason : PathError)
  /-- A percent escape is truncated or not two hexadecimal digits. -/
  | invalidPercentEscape
  /-- A percent escape stands for an ASCII byte. -/
  | encodedAscii (byte : Nat)
  /-- The bytes after one unescaping pass are not strict UTF-8. -/
  | invalidUtf8
  deriving DecidableEq, Repr

/-! ## Percent escapes -/

/-- The value of a hexadecimal digit. -/
def hexValue (c : Nat) : Option Nat :=
  if 48 ≤ c ∧ c ≤ 57 then some (c - 48)
  else if 97 ≤ c ∧ c ≤ 102 then some (c - 87)
  else if 65 ≤ c ∧ c ≤ 70 then some (c - 55)
  else none

/-- The byte two hexadecimal digits stand for. -/
def escapeValue (high low : Nat) : Option Nat :=
  match hexValue high, hexValue low with
  | some h, some l => some (h * 16 + l)
  | _, _ => none

/-- Puts a byte in front of a successful result. -/
def prepend (b : Nat) : Except DecodeError Bytes → Except DecodeError Bytes
  | .ok rest => .ok (b :: rest)
  | .error reason => .error reason

/-- Removes percent escapes in one left-to-right pass. An escape must be
complete, hexadecimal, and stand for a byte of 128 or above; a literal
backslash or control character is refused. -/
def unescape : Bytes → Except DecodeError Bytes
  | [] => .ok []
  | [b] =>
    if b = 37 then .error .invalidPercentEscape
    else if Route.isUnsafe b then .error (.path .unsafeLiteral)
    else .ok [b]
  | [b, c] =>
    if b = 37 then .error .invalidPercentEscape
    else if Route.isUnsafe b then .error (.path .unsafeLiteral)
    else prepend b (unescape [c])
  | b :: high :: low :: rest =>
    if b = 37 then
      match escapeValue high low with
      | none => .error .invalidPercentEscape
      | some value =>
        if value < 128 then .error (.encodedAscii value) else prepend value (unescape rest)
    else if Route.isUnsafe b then .error (.path .unsafeLiteral)
    else prepend b (unescape (high :: low :: rest))

/-! ## Decoding -/

/-- Splits decoded text at `/`, normalizes each segment, and checks the
segments. -/
def canonicalize (n : Normalizer) (decoded : Text) : Except DecodeError Path :=
  match decoded with
  | [] => .error (.path .notAbsolute)
  | _ :: rest =>
    if rest.isEmpty then .ok []
    else
      match Route.segmentError ((splitOn 47 rest).map n.apply) with
      | some reason => .error (.path reason)
      | none => .ok ((splitOn 47 rest).map n.apply)

/-- Decodes the path part of a raw request target. -/
def decodePath (n : Normalizer) (raw : Bytes) : Except DecodeError Path :=
  match raw with
  | [] => .error (.path .notAbsolute)
  | first :: rest =>
    if first ≠ 47 then .error (.path .notAbsolute)
    else if rest.getLast? = some 47 then .error (.path .trailingSlash)
    else
      match unescape (first :: rest) with
      | .error reason => .error reason
      | .ok bytes =>
        match utf8Decode bytes with
        | none => .error .invalidUtf8
        | some decoded => canonicalize n decoded

/-- Decodes a raw request target: a fragment is refused, the query is
dropped, and the rest is decoded as a path. -/
def decodeTarget (n : Normalizer) (raw : Bytes) : Except DecodeError Path :=
  if raw.contains 35 then .error (.path .fragment) else decodePath n (splitFirst 63 raw).1

/-- The canonical spelling of a path: the UTF-8 encoding of its rendering,
with no escapes. -/
def canonicalBytes (path : Path) : Bytes :=
  utf8Encode (renderPath path)

/-! ## Splitting -/

/-- No piece of a split contains the separator. -/
theorem splitOn_no_sep (sep : Nat) : ∀ value : Text, ∀ piece ∈ splitOn sep value, sep ∉ piece
  | [] => by simp [splitOn]
  | c :: rest => by
    have tail := splitOn_no_sep sep rest
    simp only [splitOn]
    split
    · intro piece member
      rcases List.mem_cons.mp member with empty | inside
      · rw [empty]; simp
      · exact tail piece inside
    · rename_i differs
      cases shape : splitOn sep rest with
      | nil => exact absurd shape (Hub.Retention.splitOn_ne_nil sep rest)
      | cons first more =>
        rw [shape] at tail
        intro piece member
        simp only [Hub.Retention.consHead, List.mem_cons] at member
        rcases member with isFirst | inside
        · rw [isFirst]
          simp only [List.mem_cons, not_or]
          exact ⟨fun same => differs same.symm, tail first (by simp)⟩
        · exact tail piece (List.mem_cons_of_mem _ inside)

/-- A character of a piece of a split is a character of the text. -/
theorem mem_of_mem_splitOn (sep : Nat) {c : Nat} :
    ∀ value : Text, ∀ piece ∈ splitOn sep value, c ∈ piece → c ∈ value
  | [] => by simp [splitOn]
  | d :: rest => by
    have tail := mem_of_mem_splitOn sep (c := c) rest
    simp only [splitOn]
    split
    · intro piece member inside
      rcases List.mem_cons.mp member with empty | later
      · rw [empty] at inside; simp at inside
      · exact List.mem_cons_of_mem _ (tail piece later inside)
    · cases shape : splitOn sep rest with
      | nil => exact absurd shape (Hub.Retention.splitOn_ne_nil sep rest)
      | cons first more =>
        rw [shape] at tail
        intro piece member inside
        simp only [Hub.Retention.consHead, List.mem_cons] at member
        rcases member with isFirst | later
        · rw [isFirst] at inside
          rcases List.mem_cons.mp inside with same | deeper
          · rw [same]; simp
          · exact List.mem_cons_of_mem _ (tail first (by simp) deeper)
        · exact List.mem_cons_of_mem _ (tail piece (List.mem_cons_of_mem _ later) inside)

/-- The text before the first separator does not contain the separator. -/
theorem splitFirst_fst_no_sep (sep : Nat) : ∀ value : Text, sep ∉ (splitFirst sep value).1
  | [] => by simp [splitFirst]
  | c :: rest => by
    simp only [splitFirst]
    split
    · simp
    · rename_i differs
      simp only [List.mem_cons, not_or]
      exact ⟨fun same => differs same.symm, splitFirst_fst_no_sep sep rest⟩

/-- A character before the first separator is a character of the text. -/
theorem mem_of_mem_splitFirst (sep : Nat) {c : Nat} :
    ∀ value : Text, c ∈ (splitFirst sep value).1 → c ∈ value
  | [] => by simp [splitFirst]
  | d :: rest => by
    simp only [splitFirst]
    split
    · simp
    · intro member
      rcases List.mem_cons.mp member with same | inside
      · rw [same]; simp
      · exact List.mem_cons_of_mem _ (mem_of_mem_splitFirst sep rest inside)

/-! ## Unescaping -/

/-- Bytes with no `%` and no unsafe character are unchanged by unescaping. -/
theorem unescape_clean : ∀ bytes : Bytes,
    (∀ b ∈ bytes, b ≠ 37 ∧ Route.isUnsafe b = false) → unescape bytes = .ok bytes
  | [], _ => rfl
  | [b], clean => by
    have head := clean b (by simp)
    simp [unescape, head.1, head.2]
  | [b, c], clean => by
    have head := clean b (by simp)
    have next := clean c (by simp)
    simp [unescape, head.1, head.2, next.1, next.2, prepend]
  | b :: high :: low :: rest, clean => by
    have head := clean b (by simp)
    have tail := unescape_clean (high :: low :: rest)
      (fun d member => clean d (List.mem_cons_of_mem _ member))
    rw [unescape]
    simp only [head.1, head.2, ↓reduceIte, Bool.false_eq_true, tail, prepend]

/-- A byte of a prepended result is the prepended byte or a byte of the
result. -/
theorem mem_prepend {b c : Nat} {result : Except DecodeError Bytes} {out : Bytes}
    (built : prepend b result = .ok out) (member : c ∈ out) :
    c = b ∨ ∃ inner, result = .ok inner ∧ c ∈ inner := by
  cases result with
  | error reason => simp [prepend] at built
  | ok inner =>
    simp only [prepend, Except.ok.injEq] at built
    rw [← built] at member
    rcases List.mem_cons.mp member with same | inside
    · exact .inl same
    · exact .inr ⟨inner, rfl, inside⟩

/-- An ASCII byte of unescaped output is a literal input byte that is
neither `%` nor an unsafe character: no escape yields ASCII. -/
theorem unescape_ascii {c : Nat} : ∀ (raw : Bytes) {out : Bytes}, unescape raw = .ok out →
    c ∈ out → c < 128 → c ∈ raw ∧ c ≠ 37 ∧ Route.isUnsafe c = false
  | [], out, done, member, _ => by
    simp only [unescape, Except.ok.injEq] at done
    rw [← done] at member
    simp at member
  | [b], out, done, member, _ => by
    simp only [unescape] at done
    split at done
    · simp at done
    · rename_i notPercent
      split at done
      · simp at done
      · rename_i safe
        simp only [Except.ok.injEq] at done
        rw [← done] at member
        simp only [List.mem_singleton] at member
        rw [member]
        exact ⟨by simp, notPercent, by simpa using safe⟩
  | [b, d], out, done, member, bound => by
    simp only [unescape] at done
    split at done
    · simp at done
    · rename_i notPercent
      split at done
      · simp at done
      · rename_i safe
        rcases mem_prepend done member with same | ⟨inner, tail, inside⟩
        · rw [same]
          exact ⟨by simp, notPercent, by simpa using safe⟩
        · have facts := unescape_ascii [d] tail inside bound
          exact ⟨List.mem_cons_of_mem _ facts.1, facts.2⟩
  | b :: high :: low :: rest, out, done, member, bound => by
    simp only [unescape] at done
    split at done
    · split at done
      · simp at done
      · rename_i value _
        split at done
        · simp at done
        · rename_i large
          rcases mem_prepend done member with same | ⟨inner, tail, inside⟩
          · omega
          · have facts := unescape_ascii rest tail inside bound
            exact ⟨List.mem_cons_of_mem _ (List.mem_cons_of_mem _
              (List.mem_cons_of_mem _ facts.1)), facts.2⟩
    · rename_i notPercent
      split at done
      · simp at done
      · rename_i safe
        rcases mem_prepend done member with same | ⟨inner, tail, inside⟩
        · rw [same]
          exact ⟨by simp, notPercent, by simpa using safe⟩
        · have facts := unescape_ascii (high :: low :: rest) tail inside bound
          exact ⟨List.mem_cons_of_mem _ facts.1, facts.2⟩

/-! ## The shape of an accepted path -/

/-- An accepted canonicalization consumed one leading character and either
nothing else, giving the root, or text whose normalized `/`-pieces are the
path and pass the segment check. -/
theorem canonicalize_shape {n : Normalizer} {decoded : Text} {path : Path}
    (accepted : canonicalize n decoded = .ok path) :
    ∃ lead rest, decoded = lead :: rest ∧
      ((rest = [] ∧ path = []) ∨
        (rest ≠ [] ∧ path = (splitOn 47 rest).map n.apply ∧ Route.segmentError path = none)) := by
  cases decoded with
  | nil => simp [canonicalize] at accepted
  | cons lead rest =>
    refine ⟨lead, rest, rfl, ?_⟩
    simp only [canonicalize] at accepted
    split at accepted
    · rename_i empty
      simp only [Except.ok.injEq] at accepted
      exact .inl ⟨List.isEmpty_iff.mp empty, accepted.symm⟩
    · rename_i nonEmpty
      split at accepted
      · simp at accepted
      · rename_i clean
        simp only [Except.ok.injEq] at accepted
        refine .inr ⟨fun empty => nonEmpty (by simp [empty]), accepted.symm, ?_⟩
        rw [← accepted]; exact clean

/-- The stages an accepted raw path went through. -/
theorem decodePath_shape {n : Normalizer} {raw : Bytes} {path : Path}
    (accepted : decodePath n raw = .ok path) :
    ∃ tail bytes decoded, raw = 47 :: tail ∧ unescape raw = .ok bytes ∧
      utf8Decode bytes = some decoded ∧ canonicalize n decoded = .ok path := by
  cases raw with
  | nil => simp [decodePath] at accepted
  | cons first rest =>
    simp only [decodePath] at accepted
    split at accepted
    · simp at accepted
    · rename_i slash
      have isSlash : first = 47 := Decidable.of_not_not slash
      split at accepted
      · simp at accepted
      · split at accepted
        · simp at accepted
        · rename_i bytes unescaped
          split at accepted
          · simp at accepted
          · rename_i decoded read
            exact ⟨rest, bytes, decoded, by rw [isSlash], unescaped, read, accepted⟩

/-- Every segment of a decoded path is non-empty and not a dot segment; its
characters are scalar values; and a routing-significant character in it is a
literal byte of the raw path that is not `/`, `%`, a backslash, or a control
character. -/
theorem decodePath_segments {n : Normalizer} (valid : n.Valid) {raw : Bytes} {path : Path}
    (accepted : decodePath n raw = .ok path) :
    ∀ segment ∈ path, segment ≠ [] ∧ segment ≠ [46] ∧ segment ≠ [46, 46] ∧
      ∀ c ∈ segment, isScalar c = true ∧ c ≠ 47 ∧ c ≠ 37 ∧ Route.isUnsafe c = false ∧
        (isStructural c = true → c ∈ raw) := by
  obtain ⟨tail, bytes, decoded, _, unescaped, read, canonical⟩ := decodePath_shape accepted
  obtain ⟨lead, rest, shape, form⟩ := canonicalize_shape canonical
  rcases form with ⟨_, isRoot⟩ | ⟨_, built, clean⟩
  · rw [isRoot]; simp
  · intro segment member
    have checked := Route.segmentError_none clean segment member
    refine ⟨checked.1, checked.2.1, checked.2.2, ?_⟩
    rw [built] at member
    obtain ⟨piece, listed, normalized⟩ := List.mem_map.mp member
    have inDecoded : ∀ c ∈ piece, c ∈ decoded := fun c inside => by
      rw [shape]; exact List.mem_cons_of_mem _ (mem_of_mem_splitOn 47 rest piece listed inside)
    have scalars : ∀ c ∈ segment, isScalar c = true := by
      rw [← normalized]
      exact valid.scalar piece (fun c inside => utf8Decode_scalar read c (inDecoded c inside))
    have literal : ∀ c ∈ segment, isStructural c = true →
        c ∈ piece ∧ c ∈ raw ∧ c ≠ 37 ∧ Route.isUnsafe c = false := by
      intro c inside structural
      have original : c ∈ piece := valid.safe piece c (by rw [normalized]; exact inside) structural
      have ascii : c < 128 := by
        simp only [isStructural, Bool.or_eq_true, beq_iff_eq, decide_eq_true_eq] at structural
        omega
      have inBytes := utf8Decode_ascii read c (inDecoded c original) ascii
      have facts := unescape_ascii raw unescaped inBytes ascii
      exact ⟨original, facts⟩
    intro c inside
    refine ⟨scalars c inside, ?_, ?_, ?_, fun structural => (literal c inside structural).2.1⟩
    · intro isSlash
      have facts := literal c inside (by rw [isSlash]; decide)
      rw [isSlash] at facts
      exact splitOn_no_sep 47 rest piece listed facts.1
    · intro isPercent
      exact (literal c inside (by rw [isPercent]; decide)).2.2.1 isPercent
    · cases unsafeChar : Route.isUnsafe c with
      | false => rfl
      | true =>
        have structural : isStructural c = true := by
          simp only [Route.isUnsafe, Bool.or_eq_true, beq_iff_eq, decide_eq_true_eq] at unsafeChar
          simp only [isStructural, Bool.or_eq_true, beq_iff_eq, decide_eq_true_eq]
          omega
        rw [(literal c inside structural).2.2.2] at unsafeChar
        exact absurd unsafeChar (by simp)

/-! ## The canonical spelling -/

/-- A join of non-empty pieces ends in a character of its last piece. -/
theorem join_last (sep : Text) : ∀ pieces : List Text, pieces ≠ [] →
    (∀ piece ∈ pieces, piece ≠ []) →
    ∃ front last, join sep pieces = front ++ [last] ∧ ∃ piece ∈ pieces, last ∈ piece
  | [], nonNil, _ => absurd rfl nonNil
  | [piece], _, nonEmpty => by
    have notNil := nonEmpty piece (by simp)
    refine ⟨piece.dropLast, piece.getLast notNil, ?_, piece, by simp, List.getLast_mem notNil⟩
    simp only [join]
    exact (List.dropLast_concat_getLast notNil).symm
  | piece :: next :: rest, _, nonEmpty => by
    obtain ⟨front, last, shape, holder, listed, inside⟩ :=
      join_last sep (next :: rest) (by simp)
        (fun p member => nonEmpty p (List.mem_cons_of_mem _ member))
    refine ⟨piece ++ sep ++ front, last, ?_, holder, List.mem_cons_of_mem _ listed, inside⟩
    simp only [join, shape, List.append_assoc]

/-- The canonical spelling of a decoded path decodes to the same path:
decoding is idempotent on its own output. -/
theorem decodePath_canonical {n : Normalizer} (valid : n.Valid) {raw : Bytes} {path : Path}
    (accepted : decodePath n raw = .ok path) : decodePath n (canonicalBytes path) = .ok path := by
  have segments := decodePath_segments valid accepted
  obtain ⟨tail, bytes, decoded, _, _, _, canonical⟩ := decodePath_shape accepted
  obtain ⟨lead, rest, _, form⟩ := canonicalize_shape canonical
  cases path with
  | nil => simp [canonicalBytes, renderPath, join, utf8Encode, encodeScalar, decodePath, unescape,
      Route.isUnsafe, utf8Decode, utf8Go, utf8Next, canonicalize]
  | cons head more =>
    rcases form with ⟨_, isRoot⟩ | ⟨_, built, clean⟩
    · simp at isRoot
    · have noSlash : ∀ segment ∈ head :: more, (47 : Nat) ∉ segment :=
        fun segment member inside => (segments segment member).2.2.2 47 inside |>.2.1 rfl
      have nonEmpty : ∀ segment ∈ head :: more, segment ≠ [] :=
        fun segment member => (segments segment member).1
      -- The rendering's characters: the separator or a character of a segment.
      have textChars : ∀ c ∈ renderPath (head :: more), c = 47 ∨
          ∃ segment ∈ head :: more, c ∈ segment := by
        intro c member
        simp only [renderPath, List.mem_cons] at member
        rcases member with slash | inside
        · exact .inl slash
        · rcases mem_join inside with inSep | found
          · exact .inl (by simpa using inSep)
          · exact .inr found
      have scalars : ∀ c ∈ renderPath (head :: more), isScalar c = true := by
        intro c member
        rcases textChars c member with slash | ⟨segment, listed, inside⟩
        · rw [slash]; decide
        · exact ((segments segment listed).2.2.2 c inside).1
      have cleanBytes : ∀ b ∈ canonicalBytes (head :: more),
          b ≠ 37 ∧ Route.isUnsafe b = false := by
        intro b member
        rcases mem_utf8Encode member with high | inText
        · refine ⟨by omega, ?_⟩
          simp only [Route.isUnsafe, Bool.or_eq_false_iff, beq_eq_false_iff_ne,
            decide_eq_false_iff_not]
          omega
        · rcases textChars b inText with slash | ⟨segment, listed, inside⟩
          · rw [slash]; decide
          · have facts := (segments segment listed).2.2.2 b inside
            exact ⟨facts.2.2.1, facts.2.2.2.1⟩
      -- The canonical bytes begin with `/` and do not end with one.
      obtain ⟨front, last, joined, holder, listed, inside⟩ :=
        join_last [47] (head :: more) (by simp) nonEmpty
      have lastNotSlash : last ≠ 47 := fun same => noSlash holder listed (by rw [← same]; exact inside)
      obtain ⟨encodedFront, finalByte, encodedLast, finalFacts⟩ := encodeScalar_last last
      have finalNotSlash : finalByte ≠ 47 := by
        rcases finalFacts with same | high
        · rw [same]; exact lastNotSlash
        · omega
      have bytesShape : canonicalBytes (head :: more) =
          47 :: (utf8Encode front ++ encodedFront ++ [finalByte]) := by
        simp only [canonicalBytes, renderPath, joined, utf8Encode, utf8Encode_append, encodedLast]
        simp [encodeScalar]
      have unescaped := unescape_clean (canonicalBytes (head :: more)) cleanBytes
      have read := utf8Decode_encode scalars
      -- Splitting the rendering returns the segments, already normalized.
      have joinedNonEmpty : join [47] (head :: more) ≠ [] :=
        join_ne_nil [47] more (nonEmpty head (by simp))
      have split : splitOn 47 (join [47] (head :: more)) = head :: more :=
        splitOn_join 47 (by simp) noSlash
      have fixed : (head :: more).map n.apply = head :: more := by
        rw [built, List.map_map]
        exact List.map_congr_left (fun piece _ => valid.idem piece)
      have recanonical : canonicalize n (renderPath (head :: more)) = .ok (head :: more) := by
        simp only [canonicalize, renderPath, List.isEmpty_iff, joinedNonEmpty, ↓reduceIte, split,
          fixed, clean]
      rw [bytesShape] at unescaped
      have untrailed : (utf8Encode front ++ encodedFront ++ [finalByte]).getLast? ≠ some 47 := by
        simp only [List.getLast?_append, List.getLast?_singleton, Option.some_or]
        exact fun same => finalNotSlash (Option.some.inj same)
      simp only [bytesShape, decodePath, ne_eq, not_true_eq_false, ↓reduceIte, untrailed,
        unescaped]
      rw [← bytesShape]
      simp only [canonicalBytes] at read ⊢
      rw [read]
      exact recanonical

/-- The segment facts for a whole target: additionally no segment contains a
query or fragment delimiter. -/
theorem decodeTarget_segments {n : Normalizer} (valid : n.Valid) {raw : Bytes} {path : Path}
    (accepted : decodeTarget n raw = .ok path) :
    ∀ segment ∈ path, segment ≠ [] ∧ segment ≠ [46] ∧ segment ≠ [46, 46] ∧
      ∀ c ∈ segment, isScalar c = true ∧ c ≠ 47 ∧ c ≠ 37 ∧ c ≠ 35 ∧ c ≠ 63 ∧
        Route.isUnsafe c = false := by
  simp only [decodeTarget] at accepted
  split at accepted
  · simp at accepted
  · rename_i noFragment
    have noHash : (35 : Nat) ∉ raw := by simpa using noFragment
    intro segment member
    have facts := decodePath_segments valid accepted segment member
    refine ⟨facts.1, facts.2.1, facts.2.2.1, ?_⟩
    intro c inside
    have each := facts.2.2.2 c inside
    refine ⟨each.1, each.2.1, each.2.2.1, ?_, ?_, each.2.2.2.1⟩
    · intro isHash
      have literal := each.2.2.2.2 (by rw [isHash]; decide)
      rw [isHash] at literal
      exact noHash (mem_of_mem_splitFirst 63 raw literal)
    · intro isQuery
      have literal := each.2.2.2.2 (by rw [isQuery]; decide)
      rw [isQuery] at literal
      exact splitFirst_fst_no_sep 63 raw literal

/-- Decoding a target is idempotent on its own canonical output. -/
theorem decodeTarget_canonical {n : Normalizer} (valid : n.Valid) {raw : Bytes} {path : Path}
    (accepted : decodeTarget n raw = .ok path) :
    decodeTarget n (canonicalBytes path) = .ok path := by
  have segments := decodeTarget_segments valid accepted
  have inner : decodePath n (splitFirst 63 raw).1 = .ok path := by
    simp only [decodeTarget] at accepted
    split at accepted
    · simp at accepted
    · exact accepted
  have again := decodePath_canonical valid inner
  have absent : ∀ mark : Nat, (mark = 35 ∨ mark = 63) → mark ∉ canonicalBytes path := by
    intro mark which member
    rcases mem_utf8Encode member with high | inText
    · omega
    · simp only [renderPath, List.mem_cons] at inText
      rcases inText with slash | inside
      · omega
      · rcases mem_join inside with inSep | ⟨segment, listed, found⟩
        · simp only [List.mem_singleton] at inSep; omega
        · have facts := (segments segment listed).2.2.2 mark found
          rcases which with isHash | isQuery
          · exact facts.2.2.2.1 isHash
          · exact facts.2.2.2.2.1 isQuery
  have noHash : (canonicalBytes path).contains 35 = false := by
    simpa using absent 35 (.inl rfl)
  simp only [decodeTarget, noHash, Bool.false_eq_true, ↓reduceIte,
    splitFirst_clean 63 (absent 63 (.inr rfl))]
  exact again

/-! ## Containment -/

/-- Resolves relative segments on a stack the way a file system does: `.`
stays, `..` removes the last segment, and removing below `floor` segments is
an escape. The stack holds the path so far, last segment first. -/
def walk (floor : Nat) (stack : Path) : Path → Option Path
  | [] => some stack.reverse
  | segment :: rest =>
    if segment = [46] then walk floor stack rest
    else if segment = [46, 46] then
      if stack.length ≤ floor then none else walk floor stack.tail rest
    else walk floor (segment :: stack) rest

/-- Resolves a relative path under a base. `none` means the relative path
tried to leave the base. -/
def resolveUnder (base relative : Path) : Option Path :=
  walk base.length base.reverse relative

/-- The walk over a relative path without dot segments appends it. -/
theorem walk_clean (floor : Nat) : ∀ (relative stack : Path),
    (∀ segment ∈ relative, segment ≠ [46] ∧ segment ≠ [46, 46]) →
    walk floor stack relative = some (stack.reverse ++ relative)
  | [], stack, _ => by simp [walk]
  | segment :: rest, stack, clean => by
    have head := clean segment (by simp)
    have tail := walk_clean floor rest (segment :: stack)
      (fun other member => clean other (List.mem_cons_of_mem _ member))
    simp [walk, head.1, head.2, tail]

/-- Resolving a relative path that has no dot segment appends it to the
base: the result is under the base. -/
theorem resolveUnder_clean {base relative : Path}
    (clean : ∀ segment ∈ relative, segment ≠ [46] ∧ segment ≠ [46, 46]) :
    resolveUnder base relative = some (base ++ relative) := by
  simp [resolveUnder, walk_clean base.length relative base.reverse clean]

/-- Decodes a raw target and matches it against the routes of its endpoint.
-/
def resolve (n : Normalizer) (raw : Bytes) (routes : List Route.Route) :
    Except DecodeError (Except Route.MatchError (Option Route.Match)) :=
  match decodeTarget n raw with
  | .error reason => .error reason
  | .ok path => .ok (Route.matchRoute path routes)

/-- For an accepted target that matches a route: the request path is the
route's base followed by the relative path, the relative path has no dot or
empty segment, and resolving it under the base gives the request path. No
accepted target leaves the matched route's base. -/
theorem matched_contained {n : Normalizer} (valid : n.Valid) {raw : Bytes} {path : Path}
    {routes : List Route.Route} {found : Route.Match}
    (accepted : decodeTarget n raw = .ok path)
    (matched : Route.matchRoute path routes = .ok (some found)) :
    found.route ∈ routes ∧ found.route.base ++ found.relative = path ∧
      Route.under found.route.base path = true ∧
      resolveUnder found.route.base found.relative = some path := by
  have segments := decodeTarget_segments valid accepted
  have relation := Route.matchRoute_relative matched
  have clean : ∀ segment ∈ found.relative, segment ≠ [46] ∧ segment ≠ [46, 46] := by
    intro segment member
    have inPath : segment ∈ path := by
      rw [← relation.2]; exact List.mem_append_right _ member
    exact ⟨(segments segment inPath).2.1, (segments segment inPath).2.2.1⟩
  refine ⟨relation.1, relation.2, ?_, ?_⟩
  · simp only [Route.under, List.isPrefixOf_iff_prefix]
    exact ⟨found.relative, relation.2⟩
  · rw [resolveUnder_clean clean, relation.2]

/-- Two spellings that decode to the same path match the same route: there
is no route confusion between spellings. -/
theorem same_path_same_route {n : Normalizer} {first second : Bytes} {path : Path}
    (routes : List Route.Route) (one : decodeTarget n first = .ok path)
    (two : decodeTarget n second = .ok path) :
    resolve n first routes = resolve n second routes := by
  simp [resolve, one, two]

/-- Every accepted spelling matches the route its canonical spelling
matches. -/
theorem spelling_matches_canonical {n : Normalizer} (valid : n.Valid) {raw : Bytes} {path : Path}
    (routes : List Route.Route) (accepted : decodeTarget n raw = .ok path) :
    resolve n raw routes = resolve n (canonicalBytes path) routes :=
  same_path_same_route routes accepted (decodeTarget_canonical valid accepted)

/-! ## Examples -/

/-- The bytes of an ASCII literal. -/
def ascii (literal : String) : Bytes :=
  text literal

/-- A decoding result as a pair, for stating examples. -/
def outcome (result : Except DecodeError Path) : Option Path × Option DecodeError :=
  match result with
  | .ok path => (some path, none)
  | .error reason => (none, some reason)

/-- The outcome of decoding an ASCII literal with the Latin-1 normalizer. -/
def attempt (literal : String) : Option Path × Option DecodeError :=
  outcome (decodeTarget .latin (ascii literal))

/-- Whether decoding an ASCII literal with the Latin-1 normalizer is refused
with exactly this reason. -/
def refuses (literal : String) (reason : DecodeError) : Bool :=
  decide (attempt literal = (none, some reason))

/-- Accepted targets. A percent-encoded `é` and a base letter with a
combining accent decode to the same path, and the query is dropped. -/
theorem decode_examples :
    attempt "/caf%C3%A9/item?x=%2f" = (some [[99, 97, 102, 0xE9], text "item"], none) ∧
      outcome (decodeTarget .latin ([47, 99, 97, 102, 101, 0xCC, 0x81] ++ ascii "/item"))
        = (some [[99, 97, 102, 0xE9], text "item"], none) ∧
      attempt "/" = (some [], none) := by
  decide

/-- Targets refused before any escape is read: not absolute, a trailing
slash, an empty or dot segment, a literal backslash, and a fragment. -/
theorem refused_shapes :
    refuses "relative" (.path .notAbsolute) = true ∧
      refuses "/a/" (.path .trailingSlash) = true ∧
      refuses "/a//b" (.path .emptySegment) = true ∧
      refuses "/a/./b" (.path .dotSegment) = true ∧
      refuses "/a/../b" (.path .dotSegment) = true ∧
      refuses "/a\\b" (.path .unsafeLiteral) = true ∧
      refuses "/a#fragment" (.path .fragment) = true := by
  decide

/-- Targets refused for their escapes: an encoded slash, a double-encoded
slash (refused at its encoded percent sign), an encoded dot, an encoded NUL,
a non-hexadecimal and a truncated escape, the overlong slash, and a
truncated UTF-8 sequence. -/
theorem refused_escapes :
    refuses "/a%2fb" (.encodedAscii 47) = true ∧
      refuses "/a%252fb" (.encodedAscii 37) = true ∧
      refuses "/a%2eb" (.encodedAscii 46) = true ∧
      refuses "/a%00b" (.encodedAscii 0) = true ∧
      refuses "/a%zz" .invalidPercentEscape = true ∧
      refuses "/a%c" .invalidPercentEscape = true ∧
      refuses "/a%C0%AFb" .invalidUtf8 = true ∧
      refuses "/a%C3" .invalidUtf8 = true := by
  decide

/-! ## Counterexample: a lenient decoder -/

namespace Lenient

/-- Decodes every well-formed escape, including one that stands for an ASCII
byte. Malformed escapes are kept literally. -/
def unescapeAny : Bytes → Bytes
  | [] => []
  | [b] => [b]
  | [b, c] => [b, c]
  | b :: high :: low :: rest =>
    if b = 37 then
      match escapeValue high low with
      | some value => value :: unescapeAny rest
      | none => b :: unescapeAny (high :: low :: rest)
    else b :: unescapeAny (high :: low :: rest)

/-- The lenient decoder: split the raw path at `/`, check the raw segments
for dot and empty segments, and only then decode escapes inside each
segment. -/
def decode (raw : Bytes) : Option Path :=
  match raw with
  | 47 :: rest =>
    match Route.segmentError (splitOn 47 rest) with
    | some _ => none
    | none => some ((splitOn 47 rest).map unescapeAny)
  | _ => none

/-- What a consumer that splits each segment at `/` again, as an origin
given the decoded path as one string does, sees. -/
def resplit (path : Path) : Path :=
  path.flatMap (splitOn 47)

/-- The route for the public tree and the route for the private tree. -/
def routes : List Route.Route :=
  [⟨1, [text "a", text "public"]⟩, ⟨2, [text "a", text "private"]⟩]

/-- The lenient decoder accepts `/a/public/%2e%2e/private`. The matcher
selects the public route, whose relative path then resolves outside the
public base: the request leaves the route it was authorized under. The
strict decoder refuses the same bytes. -/
theorem traversal_escapes :
    decode (ascii "/a/public/%2e%2e/private")
        = some [text "a", text "public", text "..", text "private"] ∧
      (Route.select [text "a", text "public", text "..", text "private"] routes).map (·.id)
        = some 1 ∧
      resolveUnder [text "a", text "public"] [text "..", text "private"] = none ∧
      resolveUnder [] [text "a", text "public", text "..", text "private"]
        = some [text "a", text "private"] ∧
      refuses "/a/public/%2e%2e/private" (.encodedAscii 46) = true := by
  decide

/-- The lenient decoder turns `/a/public%2f..%2fprivate` into two segments,
the second containing separators. The matcher sees a path under no private
route; a consumer that splits again sees `a`, `public`, `..`, `private`. The
two disagree on the path. The strict decoder refuses the same bytes. -/
theorem encoded_slash_confuses :
    decode (ascii "/a/public%2f..%2fprivate") = some [text "a", text "public/../private"] ∧
      resplit [text "a", text "public/../private"]
        = [text "a", text "public", text "..", text "private"] ∧
      refuses "/a/public%2f..%2fprivate" (.encodedAscii 47) = true := by
  decide

end Lenient

end Hub.Delivery.Target
