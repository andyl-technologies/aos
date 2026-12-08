import Terrane.Base

/-!
# The chunker

A file's bytes are cut into chunks by content, so that an edit changes only
the chunks around it and equal runs of bytes in different files are stored
once. The cut rule is FastCDC with a gear hash. There is one profile per
store format and no per-store seed: the same bytes cut the same way
everywhere, which is what lets two stores, or two tenants of one store, share
chunks without coordinating.

## The rule

A `Profile` holds three sizes (`min`, `target`, `max`), two masks, and the
gear table (one 64-bit word per byte value). To cut one chunk from the front
of the remaining bytes (`cutPoint`):

1. If at most `min` bytes remain, they are the final chunk. Nothing is
   hashed.
2. Otherwise set `fp := 0`, skip the first `min` bytes unhashed, and for each
   following byte `b`, at index `i` from `min`, set
   `fp := (fp <<< 1) + gear b` modulo 2^64 (`roll`). The chunk's length
   would now be `i + 1`. Cut after this byte when `i + 1 = max`, or when
   `fp &&& mask = 0`, where the mask is `maskSmall` while `i + 1 <= target`
   and `maskLarge` after (`cutsAt`).
3. If the bytes run out before a cut, they are the final chunk.

`chunk` repeats this until the bytes are used up. The empty input is one
empty chunk. A cut that lands exactly on the end of the input does not add an
empty chunk after it.

The production profile is `production gear`: `min` 262144, `target` 1048576,
`max` 4194304, masks `0x0000b6db6db70000` and `0x0000aab556ab0000`. Its gear
table is supplied by the identity module: entry `b` is the little-endian
64-bit word at offset `8 * b` of the first 2048 bytes of the BLAKE3
extendable output over `"terrane-gear-v1" ++ [0x00]`.

A profile must have `0 < min <= target <= max` and `min < max`
(`Profile.WellFormed`). With `min = max` a non-final chunk would need a
length above `min` and at most `max`, which is impossible, so that case is
excluded.

## What an implementer does

Implement `cutPoint` as a loop over a buffer and call it repeatedly; the
state is one 64-bit word, reset to zero at every cut. `chunkLengths` is that
loop over a `ByteArray`, and `chunkLengths_eq` proves it equal to the list
specification `chunk`. A cut decision reads only the bytes of its own chunk,
so a chunk's boundary is checked from the chunk alone (`validChunking`) and a
store refuses a manifest whose boundaries are not the canonical ones.

## Theorems

* `cutPoint_bounds`: a cut gives a chunk longer than `min` and at most `max`.
* `cutPoint_append`, `cutPoint_take`: a cut depends only on the bytes before
  it; bytes after it never change it.
* `chunk_flatten`: the chunks concatenate to the input.
* `chunk_nil`, `chunk_nonempty`: the empty input is exactly one empty chunk,
  and no other input has an empty chunk.
* `chunk_length_le_max`: no chunk is longer than `max`.
* `chunk_interior`, `chunk_interior_length`: every chunk but the last ends at
  a cut of its own bytes, so its length is above `min` and at most `max`.
* `chunk_single`: each chunk, chunked alone, is itself.
* `validChunking_iff`: the local check accepts a list of chunks exactly when
  it is `chunk` of their concatenation.
* `validChunking_unique`: bytes have one valid chunking.
* `chunk_append`, `chunk_resync`: after a prefix that ends at a cut, the rest
  chunks as it would alone, whatever the prefix was.
* `chunkLengths_eq`: the `ByteArray` loop computes the lengths of `chunk`.
-/

namespace Terrane.Chunker

/-! ## Profile -/

/-- The chunker's parameters. -/
structure Profile where
  /-- Bytes at the start of every chunk that are never hashed. A cut gives a
  chunk longer than this. -/
  min : Nat
  /-- The length up to which the harder mask applies. Chunk lengths
  concentrate around it. -/
  target : Nat
  /-- The longest chunk. A chunk that reaches this length is cut there. -/
  max : Nat
  /-- The mask while the chunk's length is at most `target`. It has more bits
  set, so a cut is less likely. -/
  maskSmall : UInt64
  /-- The mask once the chunk's length exceeds `target`. It has fewer bits
  set, so a cut is more likely. -/
  maskLarge : UInt64
  /-- The gear table: one word per byte value. -/
  gear : UInt8 → UInt64

/-- A usable profile: `0 < min <= target <= max` and `min < max`. -/
def Profile.WellFormed (p : Profile) : Prop :=
  0 < p.min ∧ p.min ≤ p.target ∧ p.target ≤ p.max ∧ p.min < p.max

/-- Well-formedness is four comparisons, so a profile is checked when read. -/
instance (p : Profile) : Decidable p.WellFormed :=
  inferInstanceAs (Decidable (_ ∧ _ ∧ _ ∧ _))

/-- The production minimum: 256 KiB. -/
def minSize : Nat := 262144

/-- The production target: 1 MiB. -/
def targetSize : Nat := 1048576

/-- The production maximum: 4 MiB. -/
def maxSize : Nat := 4194304

/-- The production mask up to the target: 22 bits. -/
def maskSmall : UInt64 := 0x0000b6db6db70000

/-- The production mask past the target: 18 bits. -/
def maskLarge : UInt64 := 0x0000aab556ab0000

/-- The production profile over a gear table. Every store uses this profile
with the one gear table the identity module derives. -/
def production (gear : UInt8 → UInt64) : Profile :=
  ⟨minSize, targetSize, maxSize, maskSmall, maskLarge, gear⟩

/-- The production profile is well-formed whatever the gear table. -/
theorem production_wellFormed (gear : UInt8 → UInt64) : (production gear).WellFormed :=
  by simp [Profile.WellFormed, production, minSize, targetSize, maxSize]

/-! ## One cut -/

/-- The mask that applies when the chunk would have this length. -/
def Profile.mask (p : Profile) (length : Nat) : UInt64 :=
  if length ≤ p.target then p.maskSmall else p.maskLarge

/-- The fingerprint after one more byte: shift left one bit and add the
byte's gear word, modulo 2^64. -/
def roll (p : Profile) (fp : UInt64) (b : UInt8) : UInt64 :=
  (fp <<< 1) + p.gear b

/-- Whether to cut, given the fingerprint after the byte that brings the
chunk to `length`: at `max` always, otherwise when the masked fingerprint is
zero. -/
def cutsAt (p : Profile) (fp : UInt64) (length : Nat) : Bool :=
  decide (p.max ≤ length) || fp &&& p.mask length == 0

/-- Hashes forward from a chunk that has `len` bytes and fingerprint `fp`.
Returns the chunk's length at the first cut, or `none` when the bytes run out
first. -/
def scan (p : Profile) (fp : UInt64) (len : Nat) : Bytes → Option Nat
  | [] => none
  | b :: rest =>
    if cutsAt p (roll p fp b) (len + 1) then some (len + 1)
    else scan p (roll p fp b) (len + 1) rest

/-- Where the first chunk of `bytes` is cut: `some n` when the cut rule fires
after `n` bytes, `none` when all of `bytes` is one final chunk. `some n` with
`n = bytes.length` is a cut that lands exactly on the end. -/
def cutPoint (p : Profile) (bytes : Bytes) : Option Nat :=
  if bytes.length ≤ p.min then none else scan p 0 p.min (bytes.drop p.min)

/-- Without a cut the length stays below `max`. -/
theorem lt_max_of_not_cutsAt {p : Profile} {fp : UInt64} {length : Nat}
    (h : ¬cutsAt p fp length = true) : length < p.max := by
  simp only [cutsAt, Bool.or_eq_true, decide_eq_true_eq, not_or] at h
  omega

/-- A scan that cuts consumes at least one byte, stays within its input, and
stays within `max` when it started below it. -/
theorem scan_bounds {p : Profile} {rest : Bytes} : ∀ {fp : UInt64} {len n : Nat},
    scan p fp len rest = some n → len < n ∧ n ≤ len + rest.length ∧ (len < p.max → n ≤ p.max) := by
  induction rest with
  | nil => intro fp len n h; simp [scan] at h
  | cons b rest ih =>
    intro fp len n h
    by_cases cuts : cutsAt p (roll p fp b) (len + 1) = true
    · simp only [scan, cuts, ↓reduceIte, Option.some.injEq] at h
      simp only [List.length_cons]
      omega
    · simp only [scan, cuts] at h
      have bounds := ih h
      have below := lt_max_of_not_cutsAt cuts
      simp only [List.length_cons]
      omega

/-- A scan that runs out of bytes ended below `max`. -/
theorem scan_none {p : Profile} {rest : Bytes} : ∀ {fp : UInt64} {len : Nat},
    scan p fp len rest = none → len < p.max → len + rest.length < p.max := by
  induction rest with
  | nil => intro fp len _ below; simpa using below
  | cons b rest ih =>
    intro fp len h _
    by_cases cuts : cutsAt p (roll p fp b) (len + 1) = true
    · simp [scan, cuts] at h
    · simp only [scan, cuts] at h
      have := ih h (lt_max_of_not_cutsAt cuts)
      simp only [List.length_cons]
      omega

/-- Bytes after a cut do not change it. -/
theorem scan_append {p : Profile} {bytes : Bytes} (after : Bytes) : ∀ {fp : UInt64} {len n : Nat},
    scan p fp len bytes = some n → scan p fp len (bytes ++ after) = some n := by
  induction bytes with
  | nil => intro fp len n h; simp [scan] at h
  | cons b rest ih =>
    intro fp len n h
    by_cases cuts : cutsAt p (roll p fp b) (len + 1) = true
    · simpa [scan, cuts] using h
    · simp only [scan, cuts] at h
      simpa [scan, cuts] using ih h

/-- A cut is decided by the bytes up to it. -/
theorem scan_take {p : Profile} {bytes : Bytes} : ∀ {fp : UInt64} {len n : Nat},
    scan p fp len bytes = some n → scan p fp len (bytes.take (n - len)) = some n := by
  induction bytes with
  | nil => intro fp len n h; simp [scan] at h
  | cons b rest ih =>
    intro fp len n h
    by_cases cuts : cutsAt p (roll p fp b) (len + 1) = true
    · simp only [scan, cuts, ↓reduceIte, Option.some.injEq] at h
      subst h
      have one : len + 1 - len = 1 := by omega
      simp [one, scan, cuts]
    · simp only [scan, cuts] at h
      have bounds := scan_bounds h
      have step : n - len = (n - (len + 1)) + 1 := by omega
      rw [step, List.take_succ_cons]
      simpa [scan, cuts] using ih h

/-- A cut gives a chunk longer than `min`, within the input, and at most
`max`. -/
theorem cutPoint_bounds {p : Profile} {bytes : Bytes} {n : Nat} (h : cutPoint p bytes = some n) :
    p.min < n ∧ n ≤ bytes.length ∧ (p.min < p.max → n ≤ p.max) := by
  unfold cutPoint at h
  split at h
  · cases h
  · have bounds := scan_bounds h
    simp only [List.length_drop] at bounds
    omega

/-- Bytes with no cut are no longer than `max`. -/
theorem cutPoint_none {p : Profile} {bytes : Bytes} (wf : p.WellFormed)
    (h : cutPoint p bytes = none) : bytes.length ≤ p.max := by
  have ⟨_, _, _, below⟩ := wf
  unfold cutPoint at h
  split at h
  · omega
  · have := scan_none h below
    simp only [List.length_drop] at this
    omega

/-- A cut does not depend on what follows it: appending bytes leaves it where
it was. -/
theorem cutPoint_append {p : Profile} {bytes : Bytes} {n : Nat} (after : Bytes)
    (h : cutPoint p bytes = some n) : cutPoint p (bytes ++ after) = some n := by
  unfold cutPoint at h ⊢
  split at h
  · cases h
  · next long =>
    have longer : ¬(bytes ++ after).length ≤ p.min := by
      simp only [List.length_append]
      omega
    simp only [longer, ↓reduceIte]
    rw [List.drop_append_of_le_length (by omega)]
    exact scan_append after h

/-- A cut depends only on the bytes of its own chunk: the chunk alone cuts at
its own end. -/
theorem cutPoint_take {p : Profile} {bytes : Bytes} {n : Nat} (h : cutPoint p bytes = some n) :
    cutPoint p (bytes.take n) = some n := by
  have bounds := cutPoint_bounds h
  unfold cutPoint at h ⊢
  split at h
  · cases h
  · have longer : ¬(bytes.take n).length ≤ p.min := by
      simp only [List.length_take]
      omega
    simp only [longer, ↓reduceIte]
    rw [List.drop_take]
    exact scan_take h

/-! ## Chunking -/

/-- The chunks of `bytes`, in order. This is the specification; it is
executable but walks lists, so use `chunkLengths` for large inputs. -/
def chunk (p : Profile) (bytes : Bytes) : List Bytes :=
  match _found : cutPoint p bytes with
  | none => [bytes]
  | some n =>
    if n < bytes.length then bytes.take n :: chunk p (bytes.drop n)
    else [bytes]
termination_by bytes.length
decreasing_by
  have := cutPoint_bounds _found
  simp only [List.length_drop]
  omega

/-- Bytes with no cut are one chunk. -/
theorem chunk_final {p : Profile} {bytes : Bytes} (h : cutPoint p bytes = none) :
    chunk p bytes = [bytes] := by
  rw [chunk]
  split
  · rfl
  · next n found => rw [h] at found; cases found

/-- Bytes whose first cut lands on their end are one chunk; no empty chunk
follows. -/
theorem chunk_atEnd {p : Profile} {bytes : Bytes} (h : cutPoint p bytes = some bytes.length) :
    chunk p bytes = [bytes] := by
  rw [chunk]
  split
  · rfl
  · next n found =>
    rw [h] at found
    cases found
    simp

/-- A cut before the end splits off the first chunk; the rest is chunked from
a fresh state. -/
theorem chunk_cut {p : Profile} {bytes : Bytes} {n : Nat} (h : cutPoint p bytes = some n)
    (inside : n < bytes.length) : chunk p bytes = bytes.take n :: chunk p (bytes.drop n) := by
  rw [chunk]
  split
  · next found => rw [h] at found; cases found
  · next m found =>
    rw [h] at found
    cases found
    simp [inside]

/-- Induction along the chunker: prove a property for bytes with no cut, for
bytes cut exactly at their end, and for bytes cut earlier given the property
of what follows the cut. -/
theorem chunk_induct (p : Profile) {motive : Bytes → Prop}
    (final : ∀ bytes, cutPoint p bytes = none → motive bytes)
    (atEnd : ∀ bytes, cutPoint p bytes = some bytes.length → motive bytes)
    (cut : ∀ bytes n, cutPoint p bytes = some n → n < bytes.length →
      motive (bytes.drop n) → motive bytes) :
    ∀ bytes, motive bytes := by
  intro bytes
  generalize size : bytes.length = k
  induction k using Nat.strongRecOn generalizing bytes with
  | _ k ih =>
    cases found : cutPoint p bytes with
    | none => exact final bytes found
    | some n =>
      have bounds := cutPoint_bounds found
      by_cases inside : n < bytes.length
      · exact cut bytes n found inside
          (ih (bytes.drop n).length (by simp only [List.length_drop]; omega) _ rfl)
      · have : n = bytes.length := by omega
        exact atEnd bytes (this ▸ found)

/-- There is always at least one chunk. -/
theorem chunk_ne_nil (p : Profile) (bytes : Bytes) : chunk p bytes ≠ [] := by
  cases found : cutPoint p bytes with
  | none => simp [chunk_final found]
  | some n =>
    by_cases inside : n < bytes.length
    · simp [chunk_cut found inside]
    · have := cutPoint_bounds found
      have : n = bytes.length := by omega
      simp [chunk_atEnd (this ▸ found)]

/-- The chunks concatenate to the input. -/
theorem chunk_flatten (p : Profile) : ∀ bytes, (chunk p bytes).flatten = bytes := by
  intro bytes
  induction bytes using chunk_induct p
  case final bytes h =>
    simp [chunk_final h]
  case atEnd bytes h =>
    simp [chunk_atEnd h]
  case cut bytes n h inside ih =>
    simp [chunk_cut h inside, ih]

/-- The empty input is exactly one empty chunk. -/
theorem chunk_nil (p : Profile) : chunk p [] = [[]] :=
  chunk_final (by simp [cutPoint])

/-- A nonempty input has no empty chunk. -/
theorem chunk_nonempty (p : Profile) :
    ∀ bytes, bytes ≠ [] → ∀ c ∈ chunk p bytes, c ≠ [] := by
  intro bytes
  induction bytes using chunk_induct p
  case final bytes h =>
    intro nonempty c member
    simp only [chunk_final h, List.mem_singleton] at member
    exact member ▸ nonempty
  case atEnd bytes h =>
    intro nonempty c member
    simp only [chunk_atEnd h, List.mem_singleton] at member
    exact member ▸ nonempty
  case cut bytes n h inside ih =>
    intro _ c member
    have bounds := cutPoint_bounds h
    simp only [chunk_cut h inside, List.mem_cons] at member
    cases member with
    | inl first =>
      intro empty
      have : (bytes.take n).length = 0 := by rw [← first, empty]; rfl
      simp only [List.length_take] at this
      omega
    | inr later =>
      refine ih ?_ c later
      intro empty
      have : (bytes.drop n).length = 0 := by rw [empty]; rfl
      simp only [List.length_drop] at this
      omega

/-- No chunk is longer than `max`. -/
theorem chunk_length_le_max {p : Profile} (wf : p.WellFormed) :
    ∀ bytes, ∀ c ∈ chunk p bytes, c.length ≤ p.max := by
  intro bytes
  induction bytes using chunk_induct p
  case final bytes h =>
    intro c member
    simp only [chunk_final h, List.mem_singleton] at member
    exact member ▸ cutPoint_none wf h
  case atEnd bytes h =>
    intro c member
    simp only [chunk_atEnd h, List.mem_singleton] at member
    exact member ▸ (cutPoint_bounds h).2.2 wf.2.2.2
  case cut bytes n h inside ih =>
    intro c member
    simp only [chunk_cut h inside, List.mem_cons] at member
    cases member with
    | inl first =>
      have := (cutPoint_bounds h).2.2 wf.2.2.2
      rw [first, List.length_take]
      omega
    | inr later => exact ih c later

/-! ## Checking a chunking -/

/-- Whether `chunks` is a canonical chunking, checked chunk by chunk: every
chunk but the last cuts exactly at its own end, the last has no cut before
its end, and only a lone chunk may be empty. Each test reads one chunk, so a
store checks a manifest's boundaries as the chunks arrive, in any order. -/
def validChunking (p : Profile) : List Bytes → Bool
  | [] => false
  | [c] => cutPoint p c == none || cutPoint p c == some c.length
  | c :: d :: rest =>
    cutPoint p c == some c.length && (d :: rest) != [[]] && validChunking p (d :: rest)

/-- The chunker's output passes the check. -/
theorem validChunking_chunk (p : Profile) : ∀ bytes, validChunking p (chunk p bytes) = true := by
  intro bytes
  induction bytes using chunk_induct p
  case final bytes h =>
    simp [chunk_final h, validChunking, h]
  case atEnd bytes h =>
    simp [chunk_atEnd h, validChunking, h]
  case cut bytes n h inside ih =>
    have bounds := cutPoint_bounds h
    have first : cutPoint p (bytes.take n) = some (bytes.take n).length := by
      rw [cutPoint_take h, List.length_take]
      congr 1
      omega
    have joined := chunk_flatten p (bytes.drop n)
    rw [chunk_cut h inside]
    cases tail : chunk p (bytes.drop n) with
    | nil => exact absurd tail (chunk_ne_nil p _)
    | cons d rest =>
      rw [tail] at ih joined
      have notEmpty : (d :: rest) ≠ [[]] := by
        intro single
        rw [single] at joined
        have : (bytes.drop n).length = 0 := by rw [← joined]; rfl
        simp only [List.length_drop] at this
        omega
      simp [validChunking, first, ih, notEmpty]

/-- A list that passes the check is the chunker's output for its
concatenation. -/
theorem chunk_of_validChunking (p : Profile) :
    ∀ chunks, validChunking p chunks = true → chunk p chunks.flatten = chunks := by
  intro chunks
  induction chunks with
  | nil => intro valid; simp [validChunking] at valid
  | cons c tail ih =>
    cases tail with
    | nil =>
      intro valid
      simp only [validChunking, Bool.or_eq_true, beq_iff_eq] at valid
      simp only [List.flatten_cons, List.flatten_nil, List.append_nil]
      cases valid with
      | inl final => exact chunk_final final
      | inr atEnd => exact chunk_atEnd atEnd
    | cons d rest =>
      intro valid
      simp only [validChunking, Bool.and_eq_true, beq_iff_eq, bne_iff_ne] at valid
      obtain ⟨⟨first, notEmpty⟩, validTail⟩ := valid
      have tailChunks := ih validTail
      have more : (d :: rest).flatten ≠ [] := by
        intro empty
        rw [empty, chunk_nil] at tailChunks
        exact notEmpty tailChunks.symm
      have inside : c.length < (c ++ (d :: rest).flatten).length := by
        have : 0 < ((d :: rest).flatten).length := List.length_pos_iff.mpr more
        simp only [List.length_append]
        omega
      rw [List.flatten_cons, chunk_cut (cutPoint_append _ first) inside]
      simp only [List.take_left', List.drop_left', tailChunks]

/-- The check is exact: it accepts a list of chunks if and only if the
chunker produces that list from the chunks' concatenation. A store uses it to
refuse a manifest whose boundaries are not the canonical ones. -/
theorem validChunking_iff (p : Profile) (chunks : List Bytes) :
    validChunking p chunks = true ↔ chunk p chunks.flatten = chunks :=
  ⟨chunk_of_validChunking p chunks, fun h => h ▸ validChunking_chunk p chunks.flatten⟩

/-- Bytes have one valid chunking. The chunking is a function of the bytes
and the profile alone, so two writers that never met produce the same
chunks. -/
theorem validChunking_unique {p : Profile} {xs ys : List Bytes} (validX : validChunking p xs = true)
    (validY : validChunking p ys = true) (same : xs.flatten = ys.flatten) : xs = ys := by
  rw [← chunk_of_validChunking p xs validX, ← chunk_of_validChunking p ys validY, same]

/-- In a valid chunking every chunk but the last cuts at its own end. -/
theorem validChunking_interior {p : Profile} {last : Bytes} : ∀ {front : List Bytes},
    validChunking p (front ++ [last]) = true → ∀ c ∈ front, cutPoint p c = some c.length := by
  intro front
  induction front with
  | nil => intro _ c member; cases member
  | cons a front ih =>
    intro valid c member
    cases shape : front ++ [last] with
    | nil => simp at shape
    | cons d rest =>
      rw [List.cons_append, shape] at valid
      simp only [validChunking, Bool.and_eq_true, beq_iff_eq] at valid
      cases member with
      | head => exact valid.1.1
      | tail _ later => exact ih (shape ▸ valid.2) c later

/-- Every chunk but the last ends at a cut that its own bytes decide. -/
theorem chunk_interior {p : Profile} {bytes last : Bytes} {front : List Bytes}
    (h : chunk p bytes = front ++ [last]) : ∀ c ∈ front, cutPoint p c = some c.length :=
  validChunking_interior (h ▸ validChunking_chunk p bytes)

/-- Every chunk but the last is longer than `min` and at most `max`. -/
theorem chunk_interior_length {p : Profile} (wf : p.WellFormed) {bytes last : Bytes}
    {front : List Bytes} (h : chunk p bytes = front ++ [last]) :
    ∀ c ∈ front, p.min + 1 ≤ c.length ∧ c.length ≤ p.max := by
  intro c member
  have bounds := cutPoint_bounds (chunk_interior h c member)
  exact ⟨bounds.1, bounds.2.2 wf.2.2.2⟩

/-- Each chunk, chunked alone, is itself. -/
theorem chunk_single (p : Profile) (bytes : Bytes) : ∀ c ∈ chunk p bytes, chunk p c = [c] := by
  have valid := validChunking_chunk p bytes
  generalize chunk p bytes = chunks at valid
  induction chunks with
  | nil => intro c member; cases member
  | cons a tail ih =>
    intro c member
    cases tail with
    | nil =>
      simp only [List.mem_singleton] at member
      simp only [validChunking, Bool.or_eq_true, beq_iff_eq] at valid
      subst member
      exact valid.elim chunk_final chunk_atEnd
    | cons d rest =>
      simp only [validChunking, Bool.and_eq_true, beq_iff_eq] at valid
      cases member with
      | head => exact chunk_atEnd valid.1.1
      | tail _ later => exact ih valid.2 c later

/-! ## Resynchronization -/

/-- Whether the chunking of `bytes` ends at a cut: the last chunk was closed
by the cut rule and not by the bytes running out. The empty input does not
end at a cut. -/
def endsAtCut (p : Profile) (bytes : Bytes) : Bool :=
  match (chunk p bytes).getLast? with
  | some c => cutPoint p c == some c.length
  | none => false

/-- After a prefix that ends at a cut, the following bytes are chunked as
they would be alone. The chunker carries no state across a cut. -/
theorem chunk_append (p : Profile) {rest : Bytes} (more : rest ≠ []) :
    ∀ bytes, endsAtCut p bytes = true → chunk p (bytes ++ rest) = chunk p bytes ++ chunk p rest := by
  have positive : 0 < rest.length := List.length_pos_iff.mpr more
  intro bytes
  induction bytes using chunk_induct p
  case final bytes h =>
    intro ends
    simp [endsAtCut, chunk_final h, h] at ends
  case atEnd bytes h =>
    intro _
    have inside : bytes.length < (bytes ++ rest).length := by
      simp only [List.length_append]
      omega
    rw [chunk_cut (cutPoint_append rest h) inside, chunk_atEnd h]
    simp
  case cut bytes n h inside ih =>
    intro ends
    have endsLater : endsAtCut p (bytes.drop n) = true := by
      cases tail : chunk p (bytes.drop n) with
      | nil => exact absurd tail (chunk_ne_nil p _)
      | cons d ds =>
        simpa [endsAtCut, chunk_cut h inside, tail, List.getLast?_cons_cons] using ends
    have insideLonger : n < (bytes ++ rest).length := by
      simp only [List.length_append]
      omega
    rw [chunk_cut (cutPoint_append rest h) insideLonger, chunk_cut h inside,
      List.take_append_of_le_length (by omega), List.drop_append_of_le_length (by omega),
      ih endsLater, List.cons_append]

/-- Resynchronization. Two inputs that differ only before a point where both
chunkings cut have the same chunks from that point on. An insertion, removal,
or edit therefore changes the chunks up to the next cut the old and new bytes
share, and every later chunk is stored once. -/
theorem chunk_resync (p : Profile) {a b rest : Bytes} (more : rest ≠ [])
    (endsA : endsAtCut p a = true) (endsB : endsAtCut p b = true) :
    chunk p (a ++ rest) = chunk p a ++ chunk p rest ∧
      chunk p (b ++ rest) = chunk p b ++ chunk p rest :=
  ⟨chunk_append p more a endsA, chunk_append p more b endsB⟩

/-! ## The loop over a byte array -/

/-- `scan` over a byte array: the chunk starts at `start` and has `len` bytes
so far. -/
def scanArray (p : Profile) (data : ByteArray) (start : Nat) (fp : UInt64) (len : Nat) :
    Option Nat :=
  if h : start + len < data.size then
    if cutsAt p (roll p fp data[start + len]) (len + 1) then some (len + 1)
    else scanArray p data start (roll p fp data[start + len]) (len + 1)
  else none
termination_by data.size - (start + len)

/-- `cutPoint` of the bytes from `start` on. -/
def cutPointArray (p : Profile) (data : ByteArray) (start : Nat) : Option Nat :=
  if data.size - start ≤ p.min then none else scanArray p data start 0 p.min

/-- Appends the lengths of the chunks of the bytes from `start` on. -/
def chunkLengthsFrom (p : Profile) (data : ByteArray) (start : Nat) (acc : Array Nat) : Array Nat :=
  match cutPointArray p data start with
  | none => acc.push (data.size - start)
  | some n =>
    if 0 < n ∧ n < data.size - start then chunkLengthsFrom p data (start + n) (acc.push n)
    else acc.push (data.size - start)
termination_by data.size - start

/-- The lengths of the chunks of a byte array, in order. It runs in time
linear in the input with constant extra space per chunk, and equals
`(chunk p bytes).map List.length` (`chunkLengths_eq`). -/
def chunkLengths (p : Profile) (data : ByteArray) : List Nat :=
  (chunkLengthsFrom p data 0 #[]).toList

/-- A byte array's list has the array's size. -/
theorem length_toList (data : ByteArray) : data.data.toList.length = data.size := by
  rw [Array.length_toList]
  rfl

/-- The array scan is the list scan of the bytes it has not read yet. -/
theorem scanArray_eq (p : Profile) (data : ByteArray) (start : Nat) : ∀ (k : Nat) (fp : UInt64)
    (len : Nat), data.size - (start + len) = k →
    scanArray p data start fp len = scan p fp len (data.data.toList.drop (start + len)) := by
  intro k
  induction k with
  | zero =>
    intro fp len remaining
    have done : ¬start + len < data.size := by omega
    have empty : data.data.toList.drop (start + len) = [] :=
      List.drop_eq_nil_of_le (by rw [length_toList]; exact Nat.le_of_not_lt done)
    rw [scanArray]
    simp only [done, ↓reduceDIte, empty, scan]
  | succ k ih =>
    intro fp len remaining
    have inside : start + len < data.size := by omega
    have next : data.data.toList.drop (start + len) =
        data[start + len] :: data.data.toList.drop (start + (len + 1)) := by
      rw [List.drop_eq_getElem_cons (by rw [length_toList]; exact inside)]
      rfl
    rw [scanArray]
    simp only [inside, ↓reduceDIte, next, scan, ih _ _ (by omega : data.size - (start + (len + 1)) = k)]

/-- The array cut point is the list cut point of the bytes from `start`. -/
theorem cutPointArray_eq (p : Profile) (data : ByteArray) (start : Nat) :
    cutPointArray p data start = cutPoint p (data.data.toList.drop start) := by
  have size : (data.data.toList.drop start).length = data.size - start := by
    rw [List.length_drop, length_toList]
  unfold cutPointArray cutPoint
  rw [size, scanArray_eq p data start _ 0 p.min rfl, List.drop_drop]

/-- The array loop appends the lengths of the list chunker's chunks. -/
theorem chunkLengthsFrom_eq (p : Profile) (data : ByteArray) : ∀ (k start : Nat) (acc : Array Nat),
    data.size - start = k →
    (chunkLengthsFrom p data start acc).toList =
      acc.toList ++ (chunk p (data.data.toList.drop start)).map List.length := by
  intro k
  induction k using Nat.strongRecOn with
  | _ k ih =>
    intro start acc remaining
    have size : (data.data.toList.drop start).length = data.size - start := by
      rw [List.length_drop, length_toList]
    rw [chunkLengthsFrom, cutPointArray_eq]
    cases found : cutPoint p (data.data.toList.drop start) with
    | none => simp [chunk_final found, size]
    | some n =>
      have bounds := cutPoint_bounds found
      by_cases inside : n < data.size - start
      · have step : 0 < n ∧ n < data.size - start := ⟨by omega, inside⟩
        simp only [step, and_self, ↓reduceIte]
        rw [ih (data.size - (start + n)) (by omega) (start + n) (acc.push n) rfl,
          chunk_cut found (by omega), List.drop_drop]
        simp only [Array.toList_push, List.map_cons, List.length_take, size,
          List.append_assoc, List.singleton_append]
        congr 2
        omega
      · have stop : ¬(0 < n ∧ n < data.size - start) := fun both => inside both.2
        have atEnd : n = (data.data.toList.drop start).length := by omega
        simp only [stop, ↓reduceIte]
        simp [chunk_atEnd (atEnd ▸ found), size]

/-- The byte-array loop computes exactly the lengths of the specification's
chunks. -/
theorem chunkLengths_eq (p : Profile) (data : ByteArray) :
    chunkLengths p data = (chunk p data.data.toList).map List.length := by
  simpa [chunkLengths] using chunkLengthsFrom_eq p data data.size 0 #[] rfl

end Terrane.Chunker
