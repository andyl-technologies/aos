import Terrane.Cbor

/-!
# Stored layouts

Every structured object in a store is one canonical value (`Terrane.Cbor`)
of a fixed shape. This module says what a fixed shape is, once, for all the
format modules.

A `Layout` is a pair of functions between a type and canonical values:
`toValue` writes, `fromValue` reads and refuses every value of another
shape. Its bytes are `encode = Cbor.encode ∘ toValue`, and `decode` is
`Cbor.decode` followed by `fromValue`. An object is `Valid` when it can be
written and is read back as itself; the objects that are not are the ones
with a number or length of 2^64 or more, or an identifier that is not 32
bytes, which no implementation can hold. A layout is `Exact` when
`fromValue` accepts a value only if `toValue` of the result is that value.
For an exact layout, decoding accepts exactly the encodings of valid objects
(`Layout.decode_eq_some_iff`), so an object has one byte string, and its
identifier can be recomputed from what was read.

An identifier inside a value is a byte string of exactly 32 bytes
(`digestValue`, `readDigest`). A list inside a value is read item by item,
and one refusal refuses the list (`traverse`).

## What an implementer must do

Decode in two steps: a strict canonical decode, then a shape check that
accepts only the arrays the format module lists, with every identifier
exactly 32 bytes. Never accept a value and re-encode it differently.

## Theorems

* `Layout.decode_encode`, `Layout.encode_of_decode`,
  `Layout.decode_eq_some_iff`: decoding accepts exactly the encodings of
  valid objects.
* `Layout.encode_injective`: different valid objects have different bytes.
* `traverse_map`, `traverse_inv`, `traverse_unique`, `traverse_self_iff`:
  reading a list item by item.
* `readDigest_digestValue_iff`, `digestValue_of_readDigest`,
  `digestValue_wellFormed`: an identifier is read back exactly when it is 32
  bytes.
* `lt_limit`: small counts are below 2^64.
-/

namespace Terrane.Format

/-! ## Layouts -/

/-- The shape of one kind of stored object: how it is written as a canonical
value and how a value is read back. -/
structure Layout (α : Type) where
  /-- The value an object is written as. -/
  toValue : α → Cbor.Value
  /-- Reads an object, refusing a value of any other shape. -/
  fromValue : Cbor.Value → Option α

variable {α β γ : Type}

/-- The bytes of an object. -/
def Layout.encode (l : Layout α) (x : α) : Bytes :=
  Cbor.encode (l.toValue x)

/-- The object some bytes hold, or `none` if they are not one canonical value
of this shape. -/
def Layout.decode (l : Layout α) (bytes : Bytes) : Option α :=
  (Cbor.decode bytes).bind l.fromValue

/-- An object that can be stored: its value can be written, and is read back
as the object. -/
def Layout.Valid (l : Layout α) (x : α) : Prop :=
  (l.toValue x).wellFormed = true ∧ l.fromValue (l.toValue x) = some x

/-- A layout that reads only what it writes: a value that is accepted is the
value of the object returned. -/
def Layout.Exact (l : Layout α) : Prop :=
  ∀ v x, l.fromValue v = some x → l.toValue x = v

/-- A valid object is read back from its bytes. -/
theorem Layout.decode_encode (l : Layout α) {x : α} (valid : l.Valid x) :
    l.decode (l.encode x) = some x := by
  simp [Layout.decode, Layout.encode, Cbor.decode_encode _ valid.1, valid.2]

/-- Bytes that decode are the encoding of the object read, and that object
is valid. Re-encoding what was read never changes an identifier. -/
theorem Layout.encode_of_decode {l : Layout α} (exact : l.Exact) {bytes : Bytes} {x : α}
    (h : l.decode bytes = some x) : l.encode x = bytes ∧ l.Valid x := by
  simp only [Layout.decode, Option.bind_eq_some_iff] at h
  obtain ⟨v, decoded, read⟩ := h
  have back := exact v x read
  subst back
  exact ⟨Cbor.encode_of_decode decoded, Cbor.wellFormed_of_decode decoded, read⟩

/-- Decoding accepts exactly the encodings of valid objects. -/
theorem Layout.decode_eq_some_iff {l : Layout α} (exact : l.Exact) (bytes : Bytes) (x : α) :
    l.decode bytes = some x ↔ l.Valid x ∧ l.encode x = bytes := by
  constructor
  · intro h
    exact ⟨(Layout.encode_of_decode exact h).2, (Layout.encode_of_decode exact h).1⟩
  · rintro ⟨valid, rfl⟩
    exact l.decode_encode valid

/-- Different valid objects have different bytes. -/
theorem Layout.encode_injective (l : Layout α) {x y : α} (validX : l.Valid x) (validY : l.Valid y)
    (same : l.encode x = l.encode y) : x = y := by
  have read := l.decode_encode validX
  rw [same, l.decode_encode validY] at read
  exact (Option.some.inj read).symm

/-! ## Lists -/

/-- Reads every item of a list with `f`, in order. One refusal refuses the
list. -/
def traverse (f : α → Option β) : List α → Option (List β)
  | [] => some []
  | a :: rest =>
    match f a, traverse f rest with
    | some b, some bs => some (b :: bs)
    | _, _ => none

/-- A list whose every item is read is read item by item. -/
theorem traverse_map {f : α → Option β} {g : γ → α} {h : γ → β} : ∀ {xs : List γ},
    (∀ x ∈ xs, f (g x) = some (h x)) → traverse f (xs.map g) = some (xs.map h) := by
  intro xs
  induction xs with
  | nil => intro _; rfl
  | cons x rest ih =>
    intro each
    simp [traverse, each x List.mem_cons_self,
      ih fun y member => each y (List.mem_cons_of_mem x member)]

/-- If `f` reads only what `g` writes, so does reading a list. -/
theorem traverse_inv {f : α → Option β} {g : β → α} (inv : ∀ a b, f a = some b → g b = a) :
    ∀ {as : List α} {bs : List β}, traverse f as = some bs → bs.map g = as := by
  intro as
  induction as with
  | nil => intro bs h; cases h; rfl
  | cons a rest ih =>
    intro bs h
    unfold traverse at h
    split at h
    · next b tail first later =>
      cases h
      simp [inv a b first, ih later]
    · cases h

/-- A read of a written list returns what each item is read as. -/
theorem traverse_unique {f : α → Option β} {g : γ → α} {h : γ → β} : ∀ {xs : List γ} {ys : List β},
    traverse f (xs.map g) = some ys → (∀ x ∈ xs, ∀ y, f (g x) = some y → y = h x) →
    ys = xs.map h := by
  intro xs
  induction xs with
  | nil => intro ys read _; cases read; rfl
  | cons x rest ih =>
    intro ys read each
    simp only [List.map_cons] at read
    unfold traverse at read
    split at read
    · next b tail first later =>
      cases read
      simp [each x List.mem_cons_self b first,
        ih later fun y member => each y (List.mem_cons_of_mem x member)]
    · cases read

/-- A written list is read back as itself exactly when each item is. -/
theorem traverse_self_iff {f : α → Option β} {g : β → α} {xs : List β} :
    traverse f (xs.map g) = some xs ↔ ∀ x ∈ xs, f (g x) = some x := by
  constructor
  · induction xs with
    | nil => intro _ x member; cases member
    | cons x rest ih =>
      intro read
      simp only [List.map_cons] at read
      unfold traverse at read
      split at read
      · next b tail first later =>
        simp only [Option.some.injEq, List.cons.injEq] at read
        obtain ⟨rfl, rfl⟩ := read
        intro y member
        rcases List.mem_cons.mp member with rfl | inRest
        · exact first
        · exact ih later y inRest
      · cases read
  · intro each
    simpa using traverse_map (h := id) each

/-! ## Identifiers inside values -/

/-- An identifier as a value: its 32 bytes as a byte string. -/
def digestValue (digest : Digest) : Cbor.Value :=
  .bytes digest.bytes

/-- Reads an identifier: a byte string of exactly 32 bytes. -/
def readDigest : Cbor.Value → Option Digest
  | .bytes b => if b.length = 32 then some ⟨b⟩ else none
  | _ => none

/-- An identifier is read back exactly when it is 32 bytes. -/
theorem readDigest_digestValue_iff (digest : Digest) :
    readDigest (digestValue digest) = some digest ↔ digest.bytes.length = 32 := by
  simp [readDigest, digestValue]

/-- A value read as an identifier is that identifier's value. -/
theorem digestValue_of_readDigest {v : Cbor.Value} {digest : Digest}
    (h : readDigest v = some digest) : digestValue digest = v := by
  unfold readDigest at h
  split at h
  · split at h
    · cases h; rfl
    · cases h
  · cases h

/-- Every count a node or a small array holds is far below 2^64. -/
theorem lt_limit {n : Nat} (small : n ≤ 1024) : n < Cbor.limit := by
  simp only [Cbor.limit]
  omega

/-- A written identifier is well-formed when it is 32 bytes. -/
theorem digestValue_wellFormed {digest : Digest} (whole : digest.bytes.length = 32) :
    (digestValue digest).wellFormed = true := by
  simp [digestValue, Cbor.Value.wellFormed, whole, lt_limit]

end Terrane.Format
