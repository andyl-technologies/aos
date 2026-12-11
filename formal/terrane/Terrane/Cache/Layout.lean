import Terrane.Tree
import Terrane.Sha256
import Terrane.Ident

/-!
# Shared cache primitives

Shared abstractions and digest-text helpers used across the unified cache
surfaces (`Terrane.Cache.*`, `Terrane.Nix.Catalog`, `Terrane.Cache.Store`):

* `Contents`, `Contents.file`, `bytesOf`, `fileAt`: abstract content-store
  read/write interface for projected trees (`Nix.Catalog.buildCacheTree`,
  `Cache.Store`).
* `dirAt`, `setDir`, `setEntry`, `dropEntry`: minimal canonical tree helpers.
* `isHex`, `validHash`, `sha256Hex`, `validName_of`, `validName_of_validHash`,
  `validHash_sha256Hex`, `validHash_clean`: 64-hex SHA-256 hash text validation
  and entry-name proofs.
-/

namespace Terrane.Cache

open Terrane.Tree (Entries Canonical lookup_append lookup_dir canonical_lookup canonical_empty)

/-! ## File contents -/

/-- How a projected tree reads and writes file bytes. -/
structure Contents where
  /-- The bytes a content reference names, when the store holds them. -/
  read : ContentRef → Option Bytes
  /-- Stores bytes and returns their reference. -/
  write : Bytes → ContentRef
  /-- What was written reads back. -/
  round : ∀ bytes, read (write bytes) = some bytes

/-- A regular, non-executable file holding `bytes`. -/
def Contents.file (contents : Contents) (bytes : Bytes) : Node :=
  .file false bytes.length (contents.write bytes)

/-- The bytes of a node that is a readable file. -/
def bytesOf (contents : Contents) : Option Node → Option Bytes
  | some (.file _ _ content) => contents.read content
  | _ => none

/-- The bytes of the file at a path. -/
def fileAt (contents : Contents) (tree : Node) (path : Path) : Option Bytes :=
  bytesOf contents (Tree.lookup tree path)

/-- A file a surface wrote reads back as its bytes. -/
theorem bytesOf_file (contents : Contents) (bytes : Bytes) :
    bytesOf contents (some (contents.file bytes)) = some bytes :=
  contents.round bytes

/-! ## Minimal directory helpers -/

/-- The entries of the directory at a path; empty when the path holds no
directory. -/
def dirAt (tree : Node) (path : Path) : Entries :=
  match Tree.lookup tree path with
  | some (.dir entries) => entries
  | _ => []

/-- The tree with the top-level directory `top` replaced by `entries`. -/
def setDir (tree : Node) (top : Bytes) (entries : Entries) : Node :=
  .dir (Tree.insert top (.dir entries) (dirAt tree []))

/-- The tree with `top/name` set to `node`. -/
def setEntry (tree : Node) (top name : Bytes) (node : Node) : Node :=
  setDir tree top (Tree.insert name node (dirAt tree [top]))

/-- The tree with `top/name` removed. -/
def dropEntry (tree : Node) (top name : Bytes) : Node :=
  setDir tree top (Tree.erase name (dirAt tree [top]))

/-- The directory at any path of a canonical tree is canonical. -/
theorem canonical_dirAt {tree : Node} (canon : Canonical tree) (path : Path) :
    Canonical (.dir (dirAt tree path)) := by
  unfold dirAt
  split
  · next entries found => exact canonical_lookup canon found
  · exact canonical_empty

/-! ## Names and SHA-256 hex digests -/

/-- A name is valid when it is 1 to 255 bytes, holds no `/` and no NUL, and
does not start with `.`. -/
theorem validName_of {name : Bytes} (nonempty : 0 < name.length) (short : name.length ≤ 255)
    (clean : ∀ b ∈ name, b ≠ 0x2F ∧ b ≠ 0x00) (lead : name.head? ≠ some 0x2E) :
    validName name = true := by
  have noSlash : ¬ (0x2F : UInt8) ∈ name := fun mem => (clean _ mem).1 rfl
  have noNul : ¬ (0x00 : UInt8) ∈ name := fun mem => (clean _ mem).2 rfl
  have notDot : name ≠ [0x2E] := fun eq => lead (by rw [eq]; rfl)
  have notDotDot : name ≠ [0x2E, 0x2E] := fun eq => lead (by rw [eq]; rfl)
  simp [validName, nonempty, short, noSlash, noNul, notDot, notDotDot]

/-- A lowercase hexadecimal digit: `0`-`9` or `a`-`f`. -/
def isHex (b : UInt8) : Bool :=
  (0x30 ≤ b && b ≤ 0x39) || (0x61 ≤ b && b ≤ 0x66)

/-- A SHA-256 or BLAKE3 digest in text form: exactly 64 lowercase hexadecimal digits. -/
def validHash (text : Bytes) : Bool :=
  text.length = 64 && text.all isHex

/-- The SHA-256 of some bytes as 64 lowercase hexadecimal digits. -/
def sha256Hex (bytes : Bytes) : Bytes :=
  Ident.hexEncode (Sha256.hash bytes)

/-- Every digit `hexEncode` writes is a lowercase hexadecimal digit. -/
theorem all_isHex_hexEncode (bytes : Bytes) : (Ident.hexEncode bytes).all isHex = true := by
  have digit : ∀ n, n < 16 → isHex (Ident.hexDigit n) = true := by decide
  induction bytes with
  | nil => rfl
  | cons b rest ih =>
    have small := b.toNat_lt
    simp only [Ident.hexEncode, List.all_cons, ih, Bool.and_true, Bool.and_eq_true]
    exact ⟨digit _ (by omega), digit _ (by omega)⟩

/-- The text of a SHA-256 is a valid hash text. -/
theorem validHash_sha256Hex (bytes : Bytes) : validHash (sha256Hex bytes) = true := by
  simp [validHash, sha256Hex, Ident.hexEncode_length, Sha256.hash_length, all_isHex_hexEncode]

/-- A hexadecimal digit is none of `/`, NUL, `.`, or `:`. -/
theorem isHex_clean {b : UInt8} (hex : isHex b = true) : b ≠ 0x2F ∧ b ≠ 0x00 ∧ b ≠ 0x2E ∧ b ≠ 0x3A := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> rintro rfl <;> revert hex <;> decide

/-- A hash text is a valid entry name. -/
theorem validName_of_validHash {text : Bytes} (valid : validHash text = true) :
    validName text = true := by
  simp only [validHash, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at valid
  refine validName_of (by omega) (by omega) (fun b mem => ?_) ?_
  · exact ⟨(isHex_clean (valid.2 b mem)).1, (isHex_clean (valid.2 b mem)).2.1⟩
  · intro lead
    cases text with
    | nil => cases lead
    | cons first rest =>
      cases lead
      exact (isHex_clean (valid.2 _ List.mem_cons_self)).2.2.1 rfl

/-- A hash text holds no line feed. -/
theorem validHash_clean {hash : Bytes} (valid : validHash hash = true) : 0x0A ∉ hash := by
  simp only [validHash, Bool.and_eq_true, List.all_eq_true] at valid
  intro mem
  have hex := valid.2 _ mem
  revert hex
  decide

end Terrane.Cache
