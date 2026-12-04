import Terrane.Cache.Layout
import Terrane.Refs

/-!
# OCI registry names

The names the registry surface writes into a tree, and the grammars of the
names a client sends.

* The directory names of the layout, and the two fixed prefixes: `sha256:`
  starts every digest and `../manifests/` starts every tag's link target.
* `digestOf` is a manifest's entry name; `parseDigest` turns a digest a
  client sent into the hash text a blob is stored under, and refuses any
  other algorithm or shape.
* `validRepo` is the repository name grammar of the distribution
  specification: path components `[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*` joined
  by `/`, at most 255 bytes. `validTag` is the tag grammar
  `[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}`.
* `repoKey` is a repository's directory name: its name with every `/`
  written as `:`. A repository is then one directory entry, and no
  repository's name collides with another's `manifests`, `refs`, or `tags`
  directory.

## Theorems

* `parseTarget_target`, `target_of_parseTarget`: a link target and the
  digest it names determine each other.
* `repoKey_injective`: different repository names have different directory
  names.
* `validName_repoKey`, `validName_of_validTag`, `validName_digestOf`: every
  name the surface writes is a valid entry name.
-/

namespace Terrane.Cache.Oci

open Terrane.Tree (Entries Canonical)

/-! ## Names -/

/-- `blobs`. -/
def blobsDir : Bytes := [0x62, 0x6C, 0x6F, 0x62, 0x73]

/-- `sha256`, the one algorithm directory under `blobs`. -/
def sha256Dir : Bytes := [0x73, 0x68, 0x61, 0x32, 0x35, 0x36]

/-- `repos`. -/
def reposDir : Bytes := [0x72, 0x65, 0x70, 0x6F, 0x73]

/-- `manifest-refs`: child manifest digests referenced by an image index. -/
def manifestRefsDir : Bytes := Ident.ascii "manifest-refs"

/-- `manifests`. -/
def manifestsDir : Bytes := [0x6D, 0x61, 0x6E, 0x69, 0x66, 0x65, 0x73, 0x74, 0x73]

/-- `media-types`: persisted `Content-Type` of each manifest. -/
def mediaTypesDir : Bytes := Ident.ascii "media-types"

/-- `refs`. -/
def refsDir : Bytes := [0x72, 0x65, 0x66, 0x73]

/-- `subjects`: optional OCI v1.1 `subject` manifest digest of each manifest. -/
def subjectsDir : Bytes := Ident.ascii "subjects"

/-- `tags`. -/
def tagsDir : Bytes := [0x74, 0x61, 0x67, 0x73]

/-- Default manifest `Content-Type` when a tree predates `media-types/`. -/
def defaultMediaType : Bytes := Ident.ascii "application/vnd.oci.image.manifest.v1+json"

/-- `sha256:`, the start of every digest. -/
def digestPrefix : Bytes := [0x73, 0x68, 0x61, 0x32, 0x35, 0x36, 0x3A]

/-- `../manifests/`, the start of every tag's link target. -/
def targetPrefix : Bytes :=
  [0x2E, 0x2E, 0x2F, 0x6D, 0x61, 0x6E, 0x69, 0x66, 0x65, 0x73, 0x74, 0x73, 0x2F]

/-- The digest of some bytes as the registry writes it: `sha256:` and 64
hexadecimal digits. A manifest is stored under this name. -/
def digestOf (bytes : Bytes) : Bytes :=
  digestPrefix ++ sha256Hex bytes

/-- The hash text of a digest: the digits after `sha256:`. A blob is stored
under this name. Refuses any other algorithm or shape. -/
def parseDigest (digest : Bytes) : Option Bytes :=
  if digestPrefix.isPrefixOf digest && validHash (digest.drop digestPrefix.length) then
    some (digest.drop digestPrefix.length)
  else none

/-- Every computed manifest digest parses back to its SHA-256 hex text. -/
theorem parseDigest_digestOf (bytes : Bytes) : parseDigest (digestOf bytes) = some (sha256Hex bytes) := by
  simp [parseDigest, digestOf, validHash_sha256Hex]

/-- A valid digest holds no line feed, so it can be written on one line of a
`manifest-refs` file. -/
theorem parseDigest_clean {digest hash : Bytes} (parsed : parseDigest digest = some hash) :
    0x0A ∉ digest := by
  unfold parseDigest at parsed
  split at parsed
  · next ok =>
    simp only [Bool.and_eq_true] at ok
    obtain ⟨rest, rfl⟩ := List.isPrefixOf_iff_prefix.mp ok.1
    simp only [List.drop_left] at ok
    intro mem
    rcases List.mem_append.mp mem with inPrefix | inRest
    · exact absurd inPrefix (by decide : (0x0A : UInt8) ∉ digestPrefix)
    · exact validHash_clean ok.2 inRest
  · cases parsed

/-- The link target of a tag that names a manifest digest. -/
def target (digest : Bytes) : Bytes :=
  targetPrefix ++ digest

/-- The manifest digest a link target names. -/
def parseTarget (link : Bytes) : Option Bytes :=
  if targetPrefix.isPrefixOf link then some (link.drop targetPrefix.length) else none

/-- A target reads back as the digest it was made from. -/
theorem parseTarget_target (digest : Bytes) : parseTarget (target digest) = some digest := by
  simp [parseTarget, target]

/-- Only the target made from a digest reads as that digest. -/
theorem target_of_parseTarget {link digest : Bytes} (parsed : parseTarget link = some digest) :
    link = target digest := by
  unfold parseTarget at parsed
  split at parsed
  · next starts =>
    obtain ⟨rest, rfl⟩ := List.isPrefixOf_iff_prefix.mp starts
    simp only [List.drop_left, Option.some.injEq] at parsed
    rw [← parsed]
    rfl
  · cases parsed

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
joined by `/`, at most 255 bytes in all. The first two checks after the
length follow from the component grammar; they are stated because they are
what makes the name's key a valid directory name. -/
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

/-- The directory name of a repository: its name with `/` written as `:`. -/
def repoKey (name : Bytes) : Bytes :=
  name.map fun b => if b = 0x2F then 0x3A else b

/-- A repository byte is none of the bytes a key must avoid. -/
theorem isRepoByte_clean {b : UInt8} (allowed : isRepoByte b = true) : b ≠ 0x3A ∧ b ≠ 0x00 := by
  refine ⟨?_, ?_⟩ <;> rintro rfl <;> revert allowed <;> decide

/-- Different repository names have different directory names. -/
theorem repoKey_injective {first second : Bytes} (validFirst : validRepo first = true)
    (validSecond : validRepo second = true) (same : repoKey first = repoKey second) :
    first = second := by
  have cleanFirst : ∀ b ∈ first, b ≠ 0x3A := fun b mem => by
    simp only [validRepo, Bool.and_eq_true, List.all_eq_true] at validFirst
    exact (isRepoByte_clean (validFirst.1.1.2 b mem)).1
  have cleanSecond : ∀ b ∈ second, b ≠ 0x3A := fun b mem => by
    simp only [validRepo, Bool.and_eq_true, List.all_eq_true] at validSecond
    exact (isRepoByte_clean (validSecond.1.1.2 b mem)).1
  clear validFirst validSecond
  induction first generalizing second with
  | nil =>
    cases second with
    | nil => rfl
    | cons _ _ => simp [repoKey] at same
  | cons a rest ih =>
    cases second with
    | nil => simp [repoKey] at same
    | cons b rest' =>
      simp only [repoKey, List.map_cons, List.cons.injEq] at same
      have notColonA := cleanFirst a List.mem_cons_self
      have notColonB := cleanSecond b List.mem_cons_self
      have heads : a = b := by
        have eq := same.1
        by_cases slashA : a = 0x2F <;> by_cases slashB : b = 0x2F
        · rw [slashA, slashB]
        · simp only [slashA, slashB, ite_true, ite_false] at eq
          exact absurd eq.symm notColonB
        · simp only [slashA, slashB, ite_true, ite_false] at eq
          exact absurd eq notColonA
        · simpa [slashA, slashB] using eq
      rw [heads, ih same.2 (fun b mem => cleanFirst b (List.mem_cons_of_mem _ mem))
        (fun b mem => cleanSecond b (List.mem_cons_of_mem _ mem))]

/-- A repository's directory name is a valid entry name. -/
theorem validName_repoKey {name : Bytes} (valid : validRepo name = true) :
    validName (repoKey name) = true := by
  simp only [validRepo, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at valid
  obtain ⟨⟨⟨⟨nonempty, short⟩, bytes⟩, lead⟩, _⟩ := valid
  refine validName_of (by simpa [repoKey] using nonempty) (by simpa [repoKey] using short) ?_ ?_
  · intro b mem
    simp only [repoKey, List.mem_map] at mem
    obtain ⟨a, inName, rfl⟩ := mem
    by_cases slash : a = 0x2F
    · simp [slash]
    · simp only [slash, ite_false]
      exact ⟨slash, (isRepoByte_clean (bytes a inName)).2⟩
  · cases name with
    | nil => simp at nonempty
    | cons a rest =>
      simp only [List.head?_cons, Option.any_some] at lead
      simp only [repoKey, List.map_cons, List.head?_cons, ne_eq, Option.some.injEq]
      by_cases slash : a = 0x2F
      · simp [slash]
      · simp only [slash, ite_false]
        rintro rfl
        revert lead
        decide

/-- A tag is a valid entry name. -/
theorem validName_of_validTag {tag : Bytes} (valid : validTag tag = true) :
    validName tag = true := by
  cases tag with
  | nil => cases valid
  | cons first rest =>
    simp only [validTag, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at valid
    obtain ⟨⟨word, short⟩, tail⟩ := valid
    have cleanWord : ∀ b : UInt8, (isWord b || b = 0x2E || b = 0x2D) = true →
        b ≠ 0x2F ∧ b ≠ 0x00 := by
      intro b allowed
      refine ⟨?_, ?_⟩ <;> rintro rfl <;> revert allowed <;> decide
    refine validName_of (by simp) (by simp only [List.length_cons]; omega) ?_ ?_
    · intro b mem
      rcases List.mem_cons.mp mem with rfl | inRest
      · exact cleanWord b (by simp [word])
      · exact cleanWord b (tail b inRest)
    · simp only [List.head?_cons, ne_eq, Option.some.injEq]
      rintro rfl
      revert word
      decide

/-- A manifest's digest is a valid entry name. -/
theorem validName_digestOf (bytes : Bytes) : validName (digestOf bytes) = true := by
  have valid := validHash_sha256Hex bytes
  simp only [validHash, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at valid
  have lead : ∀ b ∈ digestPrefix, b ≠ 0x2F ∧ b ≠ 0x00 := by decide
  refine validName_of ?_ ?_ ?_ ?_
  · simp [digestOf, digestPrefix]
  · simp only [digestOf, List.length_append, valid.1]
    decide
  · intro b mem
    rcases List.mem_append.mp mem with inPrefix | inHash
    · exact lead b inPrefix
    · exact ⟨(isHex_clean (valid.2 b inHash)).1, (isHex_clean (valid.2 b inHash)).2.1⟩
  · simp [digestOf, digestPrefix]

end Terrane.Cache.Oci
