import Terrane.Cache.Layout
import Terrane.Refs

/-!
# OCI registry names

The grammars and digest constructors of the OCI Distribution Spec v1.1 API:

* `defaultMediaType`: default manifest `Content-Type`.
* `digestOf` builds a `sha256:<64-hex>` digest from raw bytes; `parseDigest`
  validates and extracts the 64 lowercase hexadecimal digits, refusing any
  other algorithm or shape.
* `validRepo` is the repository name grammar of the distribution
  specification: path components `[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*` joined
  by `/`, at most 255 bytes.
* `validTag` is the tag grammar `[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}`.

## Theorems

* `parseDigest_digestOf`: every computed digest parses back to its SHA-256 hex.
* `parseDigest_spec`: every valid digest has exact length 71, starts with
  `sha256:`, contains no NUL (`0x00`), and holds a valid 64-hex hash.
* `validRepo_clean`, `validTag_clean`: neither repository names nor tags ever
  contain `:` (`0x3A`) or NUL (`0x00`), ensuring unambiguous `:`-delimited
  multimap keys under `ns = "oci"`.
-/

namespace Terrane.Cache.Oci

/-! ## Digests and defaults -/

/-- Default manifest `Content-Type` when a client omits one. -/
def defaultMediaType : Bytes := Ident.ascii "application/vnd.oci.image.manifest.v1+json"

/-- `sha256:`, the start of every digest. -/
def digestPrefix : Bytes := [0x73, 0x68, 0x61, 0x32, 0x35, 0x36, 0x3A]

/-- The digest of some bytes as the registry writes it: `sha256:` and 64
hexadecimal digits. -/
def digestOf (bytes : Bytes) : Bytes :=
  digestPrefix ++ sha256Hex bytes

/-- The hash text of a digest: the digits after `sha256:`. Refuses any other
algorithm or shape. -/
def parseDigest (digest : Bytes) : Option Bytes :=
  if digestPrefix.isPrefixOf digest && validHash (digest.drop digestPrefix.length) then
    some (digest.drop digestPrefix.length)
  else none

/-- Every computed manifest digest parses back to its SHA-256 hex text. -/
theorem parseDigest_digestOf (bytes : Bytes) : parseDigest (digestOf bytes) = some (sha256Hex bytes) := by
  simp [parseDigest, digestOf, validHash_sha256Hex]

/-- Structural characterization of `parseDigest`: `digest` equals
`digestPrefix ++ hash`, `validHash hash = true`, `digest.length = 71`, and
`0x00 ∉ digest`. -/
theorem parseDigest_spec {digest hash : Bytes} (parsed : parseDigest digest = some hash) :
    digest = digestPrefix ++ hash ∧ validHash hash = true ∧ digest.length = 71 ∧
      (0x00 : UInt8) ∉ digest := by
  unfold parseDigest at parsed
  split at parsed
  · next ok =>
    simp only [Bool.and_eq_true] at ok
    obtain ⟨rest, rfl⟩ := List.isPrefixOf_iff_prefix.mp ok.1
    simp only [List.drop_left, Option.some.injEq] at parsed ok
    subst parsed
    have hVal := ok.2
    have hLen : rest.length = 64 := by
      unfold validHash at hVal
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hVal
      exact hVal.1
    refine ⟨rfl, hVal, by simp [digestPrefix, hLen], ?_⟩
    intro mem
    rcases List.mem_append.mp mem with inPrefix | inHash
    · exact absurd inPrefix (by decide : (0x00 : UInt8) ∉ digestPrefix)
    · unfold validHash at hVal
      simp only [Bool.and_eq_true, List.all_eq_true] at hVal
      exact (isHex_clean (hVal.2 0x00 inHash)).2.1 rfl
  · cases parsed

/-- A valid digest holds no line feed. -/
theorem parseDigest_clean {digest hash : Bytes} (parsed : parseDigest digest = some hash) :
    0x0A ∉ digest := by
  obtain ⟨rfl, hVal, _, _⟩ := parseDigest_spec parsed
  intro mem
  rcases List.mem_append.mp mem with inPrefix | inRest
  · exact absurd inPrefix (by decide : (0x0A : UInt8) ∉ digestPrefix)
  · exact validHash_clean hVal inRest

/-! ## Repository and tag grammars -/

/-- A lowercase letter or a digit. -/
def isLowerAlnum (b : UInt8) : Bool :=
  (0x30 ≤ b && b ≤ 0x39) || (0x61 ≤ b && b ≤ 0x7A)

/-- A byte that may occur in a repository name. -/
def isRepoByte (b : UInt8) : Bool :=
  isLowerAlnum b || b = 0x2E || b = 0x5F || b = 0x2D || b = 0x2F

/-- Where the scan of one path component of a repository name stands. -/
inductive Scan where
  /-- Nothing read yet. -/
  | start
  /-- The last byte was a letter or digit. A component may end only here. -/
  | word
  /-- A separator is complete; a letter or digit must follow. -/
  | separator
  /-- One `_` was read; a second `_` or a letter or digit may follow. -/
  | underscore
  /-- One or more `-` were read; another `-` or a letter or digit may
  follow. -/
  | dashes

/-- One byte of a path component. The separators between runs of letters and
digits are `.`, `_`, `__`, and any number of `-`. -/
def Scan.next (state : Scan) (b : UInt8) : Option Scan :=
  if isLowerAlnum b then some .word
  else
    match state with
    | .word =>
      if b = 0x2E then some .separator
      else if b = 0x5F then some .underscore
      else if b = 0x2D then some .dashes
      else none
    | .underscore => if b = 0x5F then some .separator else none
    | .dashes => if b = 0x2D then some .dashes else none
    | _ => none

/-- One path component of a repository name:
`[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*`. -/
def validComponent (component : Bytes) : Bool :=
  match component.foldlM Scan.next .start with
  | some .word => true
  | _ => false

/-- A repository name of the distribution specification: path components
joined by `/`, at most 255 bytes in all. -/
def validRepo (name : Bytes) : Bool :=
  decide (0 < name.length) && decide (name.length ≤ 255) && name.all isRepoByte &&
    name.head?.any isLowerAlnum && (Refs.split name).all validComponent

/-- A letter, a digit, or `_`. -/
def isWord (b : UInt8) : Bool :=
  (0x30 ≤ b && b ≤ 0x39) || (0x41 ≤ b && b ≤ 0x5A) || (0x61 ≤ b && b ≤ 0x7A) || b = 0x5F

/-- A tag of the distribution specification:
`[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}`. -/
def validTag : Bytes → Bool
  | [] => false
  | first :: rest =>
    isWord first && decide (rest.length ≤ 127) &&
      rest.all fun b => isWord b || b = 0x2E || b = 0x2D

/-- A repository byte is never `:` (`0x3A`) or NUL (`0x00`). -/
theorem isRepoByte_clean {b : UInt8} (allowed : isRepoByte b = true) : b ≠ 0x3A ∧ b ≠ 0x00 := by
  refine ⟨?_, ?_⟩ <;> rintro rfl <;> revert allowed <;> decide

/-- A valid repository name is bounded by 255 bytes and contains neither `:`
(`0x3A`) nor NUL (`0x00`). -/
theorem validRepo_clean {repo : Bytes} (valid : validRepo repo = true) :
    repo.length ≤ 255 ∧ (0x3A : UInt8) ∉ repo ∧ (0x00 : UInt8) ∉ repo := by
  simp only [validRepo, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at valid
  refine ⟨valid.1.1.1.2, ?_, ?_⟩
  · intro mem; exact (isRepoByte_clean (valid.1.1.2 0x3A mem)).1 rfl
  · intro mem; exact (isRepoByte_clean (valid.1.1.2 0x00 mem)).2 rfl

/-- A valid tag is bounded by 128 bytes and contains neither `:` (`0x3A`) nor
NUL (`0x00`). -/
theorem validTag_clean {tag : Bytes} (valid : validTag tag = true) :
    tag.length ≤ 128 ∧ (0x3A : UInt8) ∉ tag ∧ (0x00 : UInt8) ∉ tag := by
  cases tag with
  | nil => cases valid
  | cons first rest =>
    simp only [validTag, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at valid
    have cleanB : ∀ b : UInt8, (isWord b || b = 0x2E || b = 0x2D) = true →
        b ≠ 0x3A ∧ b ≠ 0x00 := by
      intro b allowed
      refine ⟨?_, ?_⟩ <;> rintro rfl <;> revert allowed <;> decide
    refine ⟨by simp only [List.length_cons]; omega, ?_, ?_⟩
    · intro mem
      rcases List.mem_cons.mp mem with hEq | hIn
      · exact (cleanB first (by simp [valid.1.1])).1 hEq.symm
      · exact (cleanB 0x3A (valid.2 0x3A hIn)).1 rfl
    · intro mem
      rcases List.mem_cons.mp mem with hEq | hIn
      · exact (cleanB first (by simp [valid.1.1])).2 hEq.symm
      · exact (cleanB 0x00 (valid.2 0x00 hIn)).2 rfl

end Terrane.Cache.Oci
