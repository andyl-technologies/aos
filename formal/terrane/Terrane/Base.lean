/-!
# Bytes, digests, and hashing

Everything in Terrane is named by a digest of its bytes. This module holds the
few types every other module shares.

The abstract modules never compute a hash. They take the hash function as a
parameter and state what they need of it as a hypothesis (`CollisionFree`),
so a theorem's statement shows exactly where it relies on the hash. The
concrete function, BLAKE3 with a domain prefix, is `Terrane.Ident.id`.
-/

namespace Terrane

/-- A byte string. Lists compare lexicographically by unsigned byte with
Lean's own `<`, which is the order of every sorted structure in the model. -/
abbrev Bytes := List UInt8

/-- A 32-byte digest. -/
structure Digest where
  bytes : Bytes
  deriving DecidableEq, Repr

/-- What a digest names. The kind is part of the hashed input, so a digest of
one kind is never mistaken for one of another. -/
inductive Kind where
  /-- A run of file bytes cut by the chunker. -/
  | chunk
  /-- The ordered chunk list of one file. -/
  | manifest
  /-- One node of a directory's map. -/
  | node
  /-- A commit. -/
  | commit
  /-- A pack: many bodies stored as one object. -/
  | pack
  /-- A token's identifier. -/
  | token
  deriving DecidableEq, Repr

/-- A hash function: the digest of some bytes as a given kind. -/
abbrev Hash := Kind → Bytes → Digest

/-- No two different inputs have the same digest. No real hash function has
this property; a theorem that assumes it holds for every input an adversary
cannot make collide, which for BLAKE3 is every input anyone can compute. -/
def CollisionFree (hash : Hash) : Prop :=
  ∀ k₁ k₂ b₁ b₂, hash k₁ b₁ = hash k₂ b₂ → k₁ = k₂ ∧ b₁ = b₂

/-- What a file's bytes are stored as. A file no larger than the chunker's
minimum is one chunk; a larger one is a manifest listing its chunks. Which
case applies is decided by the size alone, so equal bytes give an equal
reference. -/
inductive ContentRef where
  /-- The file is this one chunk. -/
  | inline (chunk : Digest)
  /-- The file is the chunks this manifest lists, in order. -/
  | chunked (manifest : Digest)
  deriving DecidableEq, Repr

/-- A filesystem node. A directory lists its entries by name; `Tree.Canonical`
says when that list is a well-formed directory (valid names, strictly
ascending). There is nothing else: no owner, no time, no mode beyond the
executable bit, no hard link, no extended attribute, no device. -/
inductive Node where
  /-- A regular file. -/
  | file (executable : Bool) (size : Nat) (content : ContentRef)
  /-- A symbolic link and its target, uninterpreted. -/
  | symlink (target : Bytes)
  /-- A directory. -/
  | dir (entries : List (Bytes × Node))

/-- A valid entry name: 1 to 255 bytes, no `/`, no NUL, and neither `.` nor
`..`. A name is therefore exactly one path component. Filesystem tree entries
may hold arbitrary POSIX bytes; protocol-level names (domains, refs, tokens,
and leases) additionally satisfy `validUtf8`. -/
def validName (name : Bytes) : Bool :=
  0 < name.length && name.length ≤ 255 && !name.contains 0x2F && !name.contains 0x00 &&
    name != [0x2E] && name != [0x2E, 0x2E]

/-- Whether a byte string is valid UTF-8. Every protocol text field encoded in
CBOR major type 3 (domains, refs, token subjects, lease holders, commit author
and message) satisfies this predicate so every encoded object is valid
RFC 8949 CBOR. -/
def validUtf8 (bytes : Bytes) : Bool :=
  (String.fromUTF8? ⟨bytes.toArray⟩).isSome

/-- A valid protocol-level path component: a valid entry name whose bytes are
valid UTF-8 with no ASCII control characters (`< 0x20` or `0x7F`). -/
def validUtf8Name (name : Bytes) : Bool :=
  validName name && validUtf8 name && name.all fun b => 0x20 ≤ b && b != 0x7F

/-- Every valid protocol-level name is a valid entry name. -/
theorem validName_of_validUtf8Name {name : Bytes} (h : validUtf8Name name = true) :
    validName name = true := by
  simp only [validUtf8Name, Bool.and_eq_true] at h
  exact h.1.1

/-- A valid entry name contains no `/` (`0x2F`). -/
theorem validName_no_slash {name : Bytes} (valid : validName name = true) : 0x2F ∉ name := by
  simp only [validName, Bool.and_eq_true, Bool.not_eq_true', List.contains_eq_mem,
    decide_eq_false_iff_not] at valid
  exact valid.1.1.1.2

/-- A valid protocol-level name contains no `/` (`0x2F`). -/
theorem validUtf8Name_no_slash {name : Bytes} (valid : validUtf8Name name = true) : 0x2F ∉ name :=
  validName_no_slash (validName_of_validUtf8Name valid)

/-- Whether a writer name is a valid non-wildcard UTF-8 protocol name
(forbidding `*` and `**` pattern metacharacters as well as `/` and control bytes). -/
def validWriterName (w : Bytes) : Bool :=
  validUtf8Name w && w != [0x2A] && w != [0x2A, 0x2A]

/-- Every valid writer name is a valid UTF-8 protocol name. -/
theorem validWriterName_utf8 {w : Bytes} (h : validWriterName w = true) :
    validUtf8Name w = true := by
  simp only [validWriterName, Bool.and_eq_true] at h
  exact h.1.1

/-- Whether a catalog entry carries a live realization or an explicit deletion
tombstone. Tombstones flow through the same WAL, L1 multimap, and provenance
routing pipeline as live entries: they never leak as `200 OK` winners and block
lower-tier fallback when they win a tier. -/
inductive EntryKind where
  | live
  | tombstone
  deriving DecidableEq, Repr

/-- Canonical numeric encoding of `EntryKind` (`0` = `.live`, `1` = `.tombstone`). -/
def EntryKind.toNat : EntryKind → Nat
  | .live => 0
  | .tombstone => 1

/-- Parses a canonical numeric `EntryKind` tag (`0` or `1`). -/
def EntryKind.ofNat? : Nat → Option EntryKind
  | 0 => some .live
  | 1 => some .tombstone
  | _ => none

theorem EntryKind.ofNat?_toNat (k : EntryKind) : EntryKind.ofNat? k.toNat = some k := by
  cases k <;> rfl

theorem EntryKind.toNat_of_ofNat? {n : Nat} {k : EntryKind} (h : EntryKind.ofNat? n = some k) :
    k.toNat = n := by
  cases n with
  | zero => cases h; rfl
  | succ m =>
    cases m with
    | zero => cases h; rfl
    | succ _ => cases h

theorem EntryKind.toNat_injective {a b : EntryKind} (h : a.toNat = b.toNat) : a = b := by
  have h1 := congrArg EntryKind.ofNat? h
  rw [ofNat?_toNat, ofNat?_toNat] at h1
  exact Option.some.inj h1

/-- A path: entry names from the root down. The empty path is the root. -/
abbrev Path := List Bytes

/-! ## Slash-separated byte paths -/

namespace SlashPath

/-- Puts a byte in front of the first component. -/
def pushFront (b : UInt8) : List Bytes → List Bytes
  | [] => [[b]]
  | first :: rest => (b :: first) :: rest

/-- Splits text at every `/` (`0x2F`). The result is never empty, and empty
components are kept, so that no malformed text is silently repaired. -/
def split : Bytes → List Bytes
  | [] => [[]]
  | b :: rest => if b = 0x2F then [] :: split rest else pushFront b (split rest)

/-- Joins components with `/` (`0x2F`). -/
def join : List Bytes → Bytes
  | [] => []
  | [last] => last
  | first :: second :: rest => first ++ 0x2F :: join (second :: rest)

theorem split_ne_nil : ∀ (text : Bytes), split text ≠ []
  | [] => by simp [split]
  | b :: rest => by
    rw [split]
    split
    · simp
    · cases h : split rest <;> simp [pushFront]

theorem split_of_no_slash : ∀ {c : Bytes}, 0x2F ∉ c → split c = [c]
  | [], _ => rfl
  | b :: c, free => by
    have ⟨ne, free'⟩ : ¬(0x2F = b) ∧ 0x2F ∉ c := by simpa using free
    have ne' : ¬b = 0x2F := fun eq => ne eq.symm
    simp [split, ne', split_of_no_slash free', pushFront]

theorem split_append : ∀ {c : Bytes} (rest : Bytes), 0x2F ∉ c →
    split (c ++ 0x2F :: rest) = c :: split rest
  | [], rest, _ => by simp [split]
  | b :: c, rest, free => by
    have ⟨ne, free'⟩ : ¬(0x2F = b) ∧ 0x2F ∉ c := by simpa using free
    have ne' : ¬b = 0x2F := fun eq => ne eq.symm
    simp [split, ne', split_append rest free', pushFront]

/-- Splitting inverts joining for components that contain no `/`. -/
theorem split_join : ∀ {parts : List Bytes}, parts ≠ [] → (∀ c ∈ parts, 0x2F ∉ c) →
    split (join parts) = parts
  | [], nonempty, _ => absurd rfl nonempty
  | [last], _, free => split_of_no_slash (free last (by simp))
  | first :: second :: rest, _, free => by
    rw [join, split_append _ (free first (by simp)),
      split_join (by simp) (fun c mem => free c (List.mem_cons_of_mem _ mem))]

/-- Joining inverts splitting: text has one decomposition. -/
theorem join_split : ∀ (text : Bytes), join (split text) = text
  | [] => rfl
  | b :: rest => by
    have ih := join_split rest
    rw [split]
    cases parts : split rest with
    | nil => exact absurd parts (split_ne_nil rest)
    | cons first more =>
      rw [parts] at ih
      split
      · next slash => rw [join, List.nil_append, ih, slash]
      · cases more <;> simp_all [pushFront, join]

end SlashPath

end Terrane
