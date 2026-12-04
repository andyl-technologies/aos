import Terrane.Format.Index.Read

/-!
# Which trees have a structural index

`Format.Index.fits` says a tree compiles when every number of its table
fits its field. That is a statement about the table. `Bounded` is the same
limit in the tree's own terms, and `fits_of_bounded` proves it is enough:

* The tree has at most 2^32 - 3 entries below the root. Positions and
  counts are 32-bit fields, and the tightest of them is a directory's link
  count, 2 plus its subdirectories.
* The names and link targets of the whole tree are together shorter than
  2^32 bytes (`textSize`). They are the arena, and arena offsets are 32-bit
  fields. A name is at most 255 bytes, so only very large trees or very
  long link targets reach this.
* Every file's size is below 2^64, and its content digest and sealed-file
  id are 32 bytes.

A compiler checks `Bounded` before it writes anything and refuses a tree
outside it; there is no larger format to fall back to.

## Theorems

* `arena_flatten`: the arena's length is the tree's `textSize`.
* `mem_run`, `mem_blocks`: where each entry of a run and of the blocks
  below it comes from.
* `fits_of_bounded`: a canonical tree within the limits compiles.
* `validate_bounded`: its compilation is accepted.
-/

namespace Terrane.Format.Index

/-! ## The arena's length -/

/-- The bytes a node itself adds to the arena besides its name: a link's
target. -/
def ownText : Node → Nat
  | .symlink target => target.length
  | _ => 0

mutual

/-- The arena bytes of everything below a node. -/
def textBelow : Node → Nat
  | .dir entries => textInner entries
  | _ => 0

/-- The arena bytes of a directory's entries and everything below them:
each entry's name, its target, and what is below it. -/
def textInner : List (Bytes × Node) → Nat
  | [] => 0
  | (name, node) :: rest => name.length + ownText node + textBelow node + textInner rest

end

/-- The arena bytes of a whole tree: every name and every link target. -/
def textSize (tree : Node) : Nat :=
  ownText tree + textBelow tree

/-- An entry's text is its name and its node's own text. -/
theorem text_row (sealing : ContentRef → Digest) (parent : Nat) (name : Bytes) (first : Nat) (node : Node) :
    (row sealing parent name first node).text.length = name.length + ownText node := by
  cases node <;> simp [row, Row.text, ownText]

/-- The arena of everything below a node is `textBelow` bytes. -/
theorem arena_descend (sealing : ContentRef → Digest) (node : Node) :
    ∀ self base : Nat, (arena (descend sealing self base node)).length = textBelow node := by
  induction node using Tree.Node.induct with
  | file executable size content => intro self base; simp [descend, arena, textBelow]
  | symlink target => intro self base; simp [descend, arena, textBelow]
  | dir entries ih =>
    intro self base
    have both : ∀ parent childBase first start : Nat,
        (arena (run sealing parent childBase entries)).length +
          (arena (blocks sealing first start entries)).length = textInner entries := by
      induction entries with
      | nil => intro _ _ _ _; simp [run, blocks, arena, textInner]
      | cons head tail ihTail =>
        obtain ⟨name, node⟩ := head
        intro parent childBase first start
        have rest := ihTail (fun other child member => ih other child (List.mem_cons_of_mem _ member)) parent
          (childBase + below node) (first + 1) (start + below node)
        have own := ih name node List.mem_cons_self first start
        simp only [run, blocks, arena, arena_append, List.length_append, text_row, own, textInner]
        omega
    simp only [descend, arena_append, List.length_append, textBelow]
    exact both self _ base _

/-- The arena of a tree's table is `textSize` bytes. -/
theorem arena_flatten (sealing : ContentRef → Digest) (tree : Node) :
    (arena (flatten sealing tree)).length = textSize tree := by
  simp [flatten, arena, text_row, arena_descend, textSize]

/-! ## Where entries come from -/

/-- An entry of a run is the entry of one child, with the child's run
starting after everything below the children before it. -/
theorem mem_run {sealing : ContentRef → Digest} {parent : Nat} {entry : Row} :
    ∀ {entries : List (Bytes × Node)} {childBase : Nat}, entry ∈ run sealing parent childBase entries →
      ∃ earlier name child later, entries = earlier ++ (name, child) :: later ∧
        entry = row sealing parent name (childBase + inner earlier) child
  | [], _, member => by simp [run] at member
  | (name, child) :: rest, childBase, member => by
    simp only [run, List.mem_cons] at member
    rcases member with first | later
    · exact ⟨[], name, child, rest, rfl, by simpa [inner] using first⟩
    · obtain ⟨earlier, otherName, other, after, split, same⟩ := mem_run later
      exact ⟨(name, child) :: earlier, otherName, other, after, by simp [split], by
        simpa [inner, Nat.add_assoc] using same⟩

/-- An entry below a directory's children is below one child, whose own
position and block follow those of the children before it. -/
theorem mem_blocks {sealing : ContentRef → Digest} {entry : Row} :
    ∀ {entries : List (Bytes × Node)} {self base : Nat}, entry ∈ blocks sealing self base entries →
      ∃ earlier name child later, entries = earlier ++ (name, child) :: later ∧
        entry ∈ descend sealing (self + earlier.length) (base + inner earlier) child
  | [], _, _, member => by simp [blocks] at member
  | (name, child) :: rest, self, base, member => by
    simp only [blocks, List.mem_append] at member
    rcases member with first | later
    · exact ⟨[], name, child, rest, rfl, by simpa [inner] using first⟩
    · obtain ⟨earlier, otherName, other, after, split, inside⟩ := mem_blocks later
      exact ⟨(name, child) :: earlier, otherName, other, after, by simp [split], by
        simpa [inner, Nat.add_assoc, Nat.add_comm 1] using inside⟩

/-! ## The limits -/

/-- What the format requires of one file. -/
def FileFits (sealing : ContentRef → Digest) (size : Nat) (content : ContentRef) : Prop :=
  size < 2 ^ 64 ∧ (contentDigest content).bytes.length = 32 ∧ (sealing content).bytes.length = 32

/-- The limits of the format, stated of the tree. -/
structure Bounded (sealing : ContentRef → Digest) (tree : Node) : Prop where
  /-- At most 2^32 - 3 entries below the root. -/
  entries : below tree + 2 < 2 ^ 32
  /-- Names and link targets are together shorter than 2^32 bytes. -/
  text : textSize tree < 2 ^ 32
  /-- Every file's size is below 2^64 and its two digests are 32 bytes. -/
  files : ∀ path executable size content, Tree.lookup tree path = some (.file executable size content) →
    FileFits sealing size content

/-- What makes one entry's numbers fit, apart from its arena offsets, in a
table of `limit + 1` entries: its parent is a position, its run ends inside
the table and is not the whole of it, and a file's fields fit. -/
def Row.Small (limit : Nat) (entry : Row) : Prop :=
  entry.parent ≤ limit ∧
    match entry.payload with
    | .file _ size content sealed =>
      size < 2 ^ 64 ∧ (contentDigest content).bytes.length = 32 ∧ sealed.bytes.length = 32
    | .symlink _ => True
    | .dir first count links => first ≤ limit + 1 ∧ count ≤ limit ∧ links ≤ limit + 2

/-- A directory has at most as many subdirectories as entries. -/
theorem subdirectories_le : ∀ entries : List (Bytes × Node), Mount.subdirectories entries ≤ entries.length
  | [] => Nat.le_refl _
  | (_, node) :: rest => by
    have := subdirectories_le rest
    cases node <;> simp [Mount.subdirectories] <;> omega

/-- The files of a canonical directory's child are files of the directory. -/
theorem files_child {sealing : ContentRef → Digest} {entries : List (Bytes × Node)} {name : Bytes} {child : Node}
    (canonical : Tree.Canonical (.dir entries)) (member : (name, child) ∈ entries)
    (files : ∀ path executable size content,
      Tree.lookup (.dir entries) path = some (.file executable size content) → FileFits sealing size content) :
    ∀ path executable size content, Tree.lookup child path = some (.file executable size content) →
      FileFits sealing size content := by
  intro path executable size content here
  refine files (name :: path) executable size content ?_
  simp [Tree.lookup, Tree.child, Tree.find_of_mem canonical.sorted member, here]

/-- Every entry below a node within the limits is small. -/
theorem small_descend {sealing : ContentRef → Digest} {limit : Nat} (node : Node) :
    ∀ self base : Nat, Tree.Canonical node →
      (∀ path executable size content, Tree.lookup node path = some (.file executable size content) →
        FileFits sealing size content) →
      self ≤ limit → base + below node ≤ limit + 1 →
      ∀ entry ∈ descend sealing self base node, entry.Small limit := by
  induction node using Tree.Node.induct with
  | file executable size content => intro _ _ _ _ _ _ entry member; simp [descend] at member
  | symlink target => intro _ _ _ _ _ _ entry member; simp [descend] at member
  | dir entries ih =>
    intro self base canonical files own room entry member
    simp only [descend, List.mem_append] at member
    simp only [below] at room
    rcases member with inRun | deeper
    · obtain ⟨earlier, name, child, later, split, same⟩ := mem_run inRun
      have inside : (name, child) ∈ entries := by rw [split]; simp
      have before : inner earlier + below child ≤ inner entries := by
        rw [split, inner_append]
        simp only [inner]
        omega
      rw [same]
      cases child with
      | file executable size content =>
        exact ⟨own, files [name] executable size content (by
          simp [Tree.lookup, Tree.child, Tree.find_of_mem canonical.sorted inside])⟩
      | symlink target => exact ⟨own, trivial⟩
      | dir children =>
        have count := subdirectories_le children
        have size : earlier.length < entries.length := by rw [split]; simp
        simp only [below] at before
        exact ⟨own, by omega, by omega, by omega⟩
    · obtain ⟨earlier, name, child, later, split, inside⟩ := mem_blocks deeper
      have listed : (name, child) ∈ entries := by rw [split]; simp
      have before : inner earlier + below child ≤ inner entries := by
        rw [split, inner_append]
        simp only [inner]
        omega
      have size : earlier.length < entries.length := by rw [split]; simp
      exact ih name child listed (base + earlier.length) (base + entries.length + inner earlier)
        (canonical.entry listed).2 (files_child canonical listed files) (by omega) (by omega) entry inside

/-- Small entries whose texts end before 2^32 fit. -/
theorem rowsFit_of_small {limit : Nat} (small : limit + 2 < 2 ^ 32) : ∀ (table : List Row) (offset : Nat),
    (∀ entry ∈ table, entry.Small limit) → offset + (arena table).length < 2 ^ 32 → rowsFit offset table = true
  | [], _, _, _ => rfl
  | entry :: rest, offset, each, room => by
    simp only [arena, List.length_append] at room
    have later := rowsFit_of_small small rest (offset + entry.text.length)
      (fun other member => each other (List.mem_cons_of_mem _ member)) (by omega)
    have own := each entry List.mem_cons_self
    obtain ⟨parent, name, payload⟩ := entry
    cases payload with
    | file executable size content sealed =>
      obtain ⟨up, size, digest, sealedLength⟩ := own
      have up : parent ≤ limit := up
      have bit : executable.toNat < 256 := by cases executable <;> decide
      have form : contentForm content < 256 := by cases content <;> simp [contentForm]
      simp only [Row.text] at room
      simp only [rowsFit, rowFits, numbers, fieldWidths, fitsWidths, digest, sealedLength, Bool.and_true,
        Bool.and_eq_true, decide_eq_true_eq, beq_self_eq_true]
      refine ⟨?_, later⟩
      and_intros <;> omega
    | symlink target =>
      have up : parent ≤ limit := own.1
      simp only [Row.text, List.length_append] at room
      simp only [rowsFit, rowFits, numbers, fieldWidths, fitsWidths, Bool.and_true, Bool.and_eq_true,
        decide_eq_true_eq]
      refine ⟨?_, later⟩
      and_intros <;> omega
    | dir first count links =>
      obtain ⟨up, start, children, linked⟩ := own
      have up : parent ≤ limit := up
      simp only [Row.text] at room
      simp only [rowsFit, rowFits, numbers, fieldWidths, fitsWidths, Bool.and_true, Bool.and_eq_true,
        decide_eq_true_eq]
      refine ⟨?_, later⟩
      and_intros <;> omega

/-- A canonical tree within the limits compiles. -/
theorem fits_of_bounded {sealing : ContentRef → Digest} {tree : Node} (canonical : Tree.Canonical tree)
    (bounded : Bounded sealing tree) : fits sealing tree = true := by
  have count : (flatten sealing tree).length = 1 + below tree := by
    simp only [flatten, List.length_cons, length_descend]
    omega
  have text := arena_flatten sealing tree
  have entries := bounded.entries
  have small : ∀ entry ∈ flatten sealing tree, entry.Small (below tree) := by
    intro entry member
    simp only [flatten, List.mem_cons] at member
    rcases member with root | deeper
    · rw [root]
      cases tree with
      | file executable size content => exact ⟨by simp [row], bounded.files [] executable size content rfl⟩
      | symlink target => exact ⟨by simp [row], trivial⟩
      | dir children =>
        have dirs := subdirectories_le children
        simp only [below]
        exact ⟨by simp [row], by omega, by omega, by omega⟩
    · exact small_descend tree 0 1 canonical bounded.files (by omega) (by omega) entry deeper
  have rows := rowsFit_of_small (limit := below tree) (by omega) (flatten sealing tree) 0 small
    (by rw [text]; have := bounded.text; omega)
  have limit := bounded.text
  simp only [fits, tableFits, rows, headerNumbers, headerWidths, fitsWidths, count, text, headerSize, rowSize,
    Bool.true_and, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq]
  refine ⟨?_, ?_, ?_, ?_⟩ <;> omega

/-- The compilation of a canonical tree within the limits is accepted, and
the index holds that tree. -/
theorem validate_bounded {sealing : ContentRef → Digest} {tree : Node} (canonical : Tree.Canonical tree)
    (bounded : Bounded sealing tree) :
    validate (compile sealing tree) = some ⟨compile sealing tree, flatten sealing tree, tree⟩ :=
  validate_compile (fits_of_bounded canonical bounded) canonical

end Terrane.Format.Index
