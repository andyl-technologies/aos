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

/-- A path: entry names from the root down. The empty path is the root. -/
abbrev Path := List Bytes

end Terrane
