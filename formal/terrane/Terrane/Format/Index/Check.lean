import Terrane.Format.Index.Read

/-!
# Checking a structural index

`Format.Index.validate` says which buffers are indexes by recompiling: it
reads the table, rebuilds the tree, compiles the tree, and compares. An
implementation maps a buffer of any size and cannot afford that. `checks`
is the same test as one pass of direct checks on the buffer, with no tree
built and nothing compiled. `checks_iff` proves the two accept exactly the
same buffers, so every theorem about a validated index holds of a buffer
that passed `checks`.

## The checks

In order. Each is a comparison of fields the buffer holds, at positions the
earlier checks put in bounds.

1. Header (`decode`). The first eight bytes are the magic. The entry table
   offset is 40. The arena offset is `40 + 104 * count`. The arena offset
   plus the arena length is at most the buffer's length.
2. Entries in range (`decode`, `decodeRow`). Every entry's kind is 1, 2, or
   3. A file's content form is 1 or 2. Every name lies inside the arena:
   name offset plus name length is at most the arena length. So does every
   link target: target offset plus size.
3. Numbers fit (`tableFits`). Every field holds its number: parent, first
   child, child count, offsets, lengths, and link count below 2^32, sizes
   below 2^64. With check 1 this bounds the entry count and the arena length
   by what the buffer holds.
4. Canonical bytes (`bytesExact`). Each entry's 104 bytes are the ones the
   compiler writes for the entry read from them (`recordsExact`): the
   executable byte is 0 or 1, byte 3 is zero, every field its kind does not
   use is zero, a file's link count is 1, and the name offset is the sum of
   the name and target lengths of all entries before it, with a link's
   target right after its name. The header's arena length is the sum of all
   those lengths, so the arena is covered exactly, in entry order, with no
   gap and no byte left over. The buffer ends with the fewest zero bytes
   that make its length a multiple of 8, and nothing follows them.
5. Layout (`laidOut`). Entry 0 has parent 0 and the empty name. Starting
   from entry 0 with the next free position 1, a walk visits every
   directory entry in order (`walkBelow`). For a directory entry at
   position `p` reached with next free position `n`, its first child index
   is `n`; its run `[n, n + count)` lies inside the table; every entry of
   the run has parent `p` and a valid name; the run's names ascend strictly
   by bytes; and its link count is 2 plus the number of directory entries
   in the run (`runChecked`). The walk then visits the run's entries in
   order, starting with next free position `n + count`; each visit returns
   the next free position for the one after. An entry that is not a
   directory leaves the next free position unchanged. The walk must end
   with next free position equal to the entry count.
6. Sealed-file ids agree (`sealedAgree`). Two file entries with the same
   content reference hold the same sealed-file id.

Check 5 is a walk, not a test of each entry alone, because the order of the
runs is part of the format: a table whose runs are each well formed and
disjoint but laid out breadth first describes the same tree with different
bytes, and must be refused so that a tree has one index. The walk is depth
first with a stack as deep as the tree; `walkBelow` bounds the depth by the
entry count. It visits each entry once, so the whole of `checks` is linear
in the buffer, apart from check 6, which needs a map from content reference
to sealed-file id.

Runs that pass check 5 cannot overlap, loop, or leave the table, every
entry but the root is in exactly one run, and every parent field names the
directory whose run holds the entry. Those are consequences
(`Read.entry_shows`, `Read.row_run_in_table`, `Read.row_parent_in_table`),
not further checks.

## Mount-consumer root guard

`validate` and `checks` accept any canonical `Node` at entry 0, including a
lone file or symbolic link. Mount consumers (`terrane-fuse` and
`Realize.expose`) require a directory root and MUST additionally enforce
`isDirRoot` (`entry[0].kind = 3`, combined in `checksMount`), rejecting any
index whose entry 0 is not a directory.

## Implementation requirements

* **Safe `mmap` (`fs-verity` or sealed `memfd`)**: treating an `mmap`
  region as an immutable byte slice after validation requires the backing
  file to be immutable; otherwise concurrent truncation or writes cause
  `SIGBUS` or TOCTOU corruption (undefined behavior in Rust). An
  implementation MUST either map a sealed cache file protected by kernel
  `fs-verity` (`FS_IOC_ENABLE_VERITY`) or read the index into a `memfd`
  sealed with `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`
  (or a private owned heap buffer) before running `checks` and serving from
  it.
* **Explicit heap DFS stack**: check 5 (`walkBelow`) traverses the tree
  depth first and can reach depth `count - 1`. Implementations MUST use an
  explicit heap-allocated work stack rather than call-stack recursion so
  deeply nested valid or hostile indexes cannot overflow the thread stack.
* **Checked arithmetic**: every offset, size, run-bound, and alignment
  computation (`40 + 104 * count`, `arenaOffset + arenaLength`,
  `nameOffset + nameLength`, `targetOffset + size`, `first + count`,
  `next + count`, and 8-byte padding) MUST use checked overflow-safe
  unsigned arithmetic (`checked_mul` / `checked_add`) so native fixed-width
  integers cannot wrap and disagree with the model's `Nat` arithmetic.

## Theorems

* `bytesExact_iff`: check 4 with check 3 holds exactly when the buffer is
  the table's encoding and the table fits.
* `laidOut_sound`, `laidOut_complete`: checks 5 and 6 hold exactly when the
  table is the table of a canonical tree, and then `rebuild` gives that
  tree.
* `checks_iff`: `checks` accepts a buffer exactly when `validate` does.
* `checks_valid`: a buffer that passes `checks` has a valid index.
* `isDirRoot_iff`, `checksMount_valid`: `isDirRoot` and `checksMount`
  enforce that entry 0 is a directory (`kind = 3`).
-/

namespace Terrane.Format.Index

/-! ## Canonical bytes -/

/-- Whether each entry's 104 bytes in the buffer are the entry's canonical
record. `position` is the first entry's position and `offset` where its
name starts in the arena. -/
def recordsExact (bytes : Bytes) : Nat → Nat → List Row → Bool
  | _, _, [] => true
  | position, offset, entry :: rest =>
    record bytes position == encodeRow offset entry &&
      recordsExact bytes (position + 1) (offset + entry.text.length) rest

/-- Checks 3 and 4: the table's numbers fit, and the buffer is, section by
section, what the compiler writes for the table: magic, header, each
entry's record, the arena, and zero padding to a multiple of 8. -/
def bytesExact (bytes : Bytes) (table : List Row) : Bool :=
  tableFits table &&
    bytes.take 8 == magic &&
    (bytes.drop 8).take 32 == pack headerWidths (headerNumbers table) &&
    recordsExact bytes 0 0 table &&
    (bytes.drop (headerSize + rowSize * table.length)).take (arena table).length == arena table &&
    bytes.length == headerSize + rowSize * table.length + (arena table).length +
      Nar.pad (headerSize + rowSize * table.length + (arena table).length) &&
    (bytes.drop (headerSize + rowSize * table.length + (arena table).length)).all (· == 0)

/-- Exact records are the entry table's bytes. -/
theorem recordsExact_rows (bytes : Bytes) : ∀ (rows : List Row) (position offset : Nat),
    recordsExact bytes position offset rows = true →
      (bytes.drop (headerSize + rowSize * position)).take (rowSize * rows.length) = encodeRows offset rows
  | [], _, _, _ => by simp [encodeRows]
  | entry :: rest, position, offset, exact => by
    simp only [recordsExact, Bool.and_eq_true, beq_iff_eq] at exact
    have later := recordsExact_rows bytes rest (position + 1) (offset + entry.text.length) exact.2
    have first := exact.1
    unfold record at first
    have size : rowSize * (entry :: rest).length = rowSize + rowSize * rest.length := by
      simp [Nat.mul_add, Nat.add_comm]
    rw [size, List.take_add, first, List.drop_drop, encodeRows]
    have next : headerSize + rowSize * position + rowSize = headerSize + rowSize * (position + 1) := by
      simp [Nat.mul_add, Nat.add_assoc]
    rw [next, later]

/-- The records of a table's own bytes are exact, from any entry on. -/
theorem recordsExact_encode (table : List Row) : ∀ later earlier : List Row, table = earlier ++ later →
    recordsExact (encode table) earlier.length (arena earlier).length later = true
  | [], _, _ => rfl
  | entry :: rest, earlier, split => by
    have further := recordsExact_encode table rest (earlier ++ [entry]) (by simp [split])
    simp only [List.length_append, List.length_cons, List.length_nil, arena_append, arena,
      List.append_nil] at further
    simp only [recordsExact, record_of_encode split, beq_self_eq_true, Bool.true_and]
    exact further

/-- A buffer cut at four positions is its five pieces. -/
theorem five_pieces (bytes : Bytes) (rows text : Nat) :
    bytes = bytes.take 8 ++ ((bytes.drop 8).take 32 ++ ((bytes.drop (headerSize + rowSize * 0)).take rows ++
      ((bytes.drop (headerSize + rows)).take text ++ bytes.drop (headerSize + rows + text)))) := by
  have cut : ∀ (list : Bytes) (count : Nat), list = list.take count ++ list.drop count :=
    fun list count => (List.take_append_drop count list).symm
  conv => lhs; rw [cut bytes 8, cut (bytes.drop 8) 32, List.drop_drop, cut (bytes.drop (8 + 32)) rows,
    List.drop_drop, cut (bytes.drop (8 + 32 + rows)) text, List.drop_drop]
  simp [headerSize]

/-- Checks 3 and 4 hold exactly when the buffer is the table's encoding and
the table fits. -/
theorem bytesExact_iff (bytes : Bytes) (table : List Row) :
    bytesExact bytes table = true ↔ encode table = bytes ∧ tableFits table = true := by
  constructor
  · intro exact
    simp only [bytesExact, Bool.and_eq_true, beq_iff_eq, List.all_eq_true] at exact
    obtain ⟨⟨⟨⟨⟨⟨fit, front⟩, header⟩, records⟩, text⟩, length⟩, zeros⟩ := exact
    refine ⟨?_, fit⟩
    have rows := recordsExact_rows bytes table 0 0 records
    have tail : bytes.drop (headerSize + rowSize * table.length + (arena table).length) =
        List.replicate (Nar.pad (headerSize + rowSize * table.length + (arena table).length)) 0 := by
      refine List.eq_replicate_iff.mpr ⟨?_, fun byte member => zeros byte member⟩
      rw [List.length_drop, length]
      omega
    rw [five_pieces bytes (rowSize * table.length) (arena table).length, front, header, rows, text, tail]
    rfl
  · intro ⟨same, fit⟩
    subst same
    have front : (encode table).take 8 = magic := List.take_left' length_magic
    have rest : (encode table).drop 8 = pack headerWidths (headerNumbers table) ++ (encodeRows 0 table ++
        (arena table ++ List.replicate (Nar.pad (headerSize + rowSize * table.length + (arena table).length)) 0)) :=
      List.drop_left' length_magic
    have header : ((encode table).drop 8).take 32 = pack headerWidths (headerNumbers table) := by
      rw [rest]
      exact List.take_left' (length_header table)
    have length : (encode table).length = headerSize + rowSize * table.length + (arena table).length +
        Nar.pad (headerSize + rowSize * table.length + (arena table).length) := by
      simp only [encode, List.length_append, length_magic, length_header, length_encodeRows, headerSize,
        List.length_replicate]
      omega
    have tail : (encode table).drop (headerSize + rowSize * table.length + (arena table).length) =
        List.replicate (Nar.pad (headerSize + rowSize * table.length + (arena table).length)) 0 := by
      unfold encode
      rw [← List.append_assoc, ← List.append_assoc, ← List.append_assoc]
      exact List.drop_left' (by
        simp only [List.length_append, length_magic, length_header, length_encodeRows, headerSize])
    have records := recordsExact_encode table table [] rfl
    simp only [List.length_nil, arena] at records
    simp only [bytesExact, fit, front, header, records, arena_of_encode table, length, tail, beq_self_eq_true,
      Bool.and_self, Bool.true_and]
    simp

/-! ## Layout -/

/-- Whether an entry is a directory's. -/
def Row.isDir (entry : Row) : Bool :=
  match entry.payload with
  | .dir _ _ _ => true
  | _ => false

/-- Whether entry 0 is a directory (`kind = 3`). Mount consumers
(`terrane-fuse` and `Realize.expose`) reject any index for which this is
false. -/
def isDirRoot : List Row → Bool
  | root :: _ => root.isDir
  | [] => false

/-- The checks on one directory entry's run. `self` is the entry's position
and `first`, `count`, `links` its fields: the run lies inside the table,
every entry of it names `self` as its parent and has a valid name, the names
ascend strictly, and the link count is 2 plus the run's directories. -/
def runChecked (table : List Row) (self first count links : Nat) : Bool :=
  ((table.drop first).take count).length == count &&
    ((table.drop first).take count).all (fun child => child.parent == self && validName child.name) &&
    decide ((((table.drop first).take count).map fun child : Row => child.name).Pairwise (· < ·)) &&
    links == 2 + (((table.drop first).take count).filter Row.isDir).length

/-- Visits the entries of a run in order. `visit` takes an entry's position,
the entry, and the next free position, and returns the next free position
after everything below the entry. -/
def walkRows (visit : Nat → Row → Nat → Option Nat) : Nat → Nat → List Row → Option Nat
  | _, next, [] => some next
  | position, next, entry :: rest =>
    match visit position entry next with
    | some after => walkRows visit (position + 1) after rest
    | none => none

/-- Visits one entry. `next` is the next free position: where the entry's
run must start if it is a directory. Returns the next free position after
everything below the entry, or nothing when a check fails. `fuel` bounds
the depth. -/
def walkBelow (table : List Row) : Nat → Nat → Row → Nat → Option Nat
  | 0, _, _, _ => none
  | fuel + 1, position, entry, next =>
    match entry.payload with
    | .dir first count links =>
      if first = next ∧ runChecked table position first count links = true then
        walkRows (walkBelow table fuel) first (first + count) ((table.drop first).take count)
      else none
    | _ => some next

/-- Check 5: entry 0 is a root, and the walk from it passes every check and
uses exactly the table. -/
def laidOut : List Row → Bool
  | [] => false
  | root :: rest =>
    root.parent == 0 && root.name == [] &&
      walkBelow (root :: rest) (root :: rest).length 0 root 1 == some (root :: rest).length

/-- Check 6: every file entry holds the sealed-file id of the first file
entry with its content reference. -/
def sealedAgree (table : List Row) : Bool :=
  table.all fun entry => reseal (sealOf table) entry == entry

/-- The direct checks on a buffer, in the order of the module comment. -/
def checks (bytes : Bytes) : Bool :=
  match decode bytes with
  | none => false
  | some table => bytesExact bytes table && laidOut table && sealedAgree table

/-- The direct checks plus the mount-consumer root guard: entry 0 must be
a directory (`kind = 3`). -/
def checksMount (bytes : Bytes) : Bool :=
  match decode bytes with
  | none => false
  | some table => bytesExact bytes table && laidOut table && sealedAgree table && isDirRoot table

/-- Every entry of a run names the run's directory as its parent. -/
theorem parent_run (sealing : ContentRef → Digest) (parent : Nat) :
    ∀ (childBase : Nat) (entries : List (Bytes × Node)), ∀ child ∈ run sealing parent childBase entries,
      child.parent = parent
  | _, [], _, member => by simp [run] at member
  | childBase, (name, node) :: rest, child, member => by
    simp only [run, List.mem_cons] at member
    rcases member with first | later
    · subst first
      cases node <;> rfl
    · exact parent_run sealing parent _ rest child later

/-- A run has one directory entry per subdirectory. -/
theorem dirs_run (sealing : ContentRef → Digest) (parent : Nat) :
    ∀ (childBase : Nat) (entries : List (Bytes × Node)),
      ((run sealing parent childBase entries).filter Row.isDir).length = Mount.subdirectories entries
  | _, [] => rfl
  | childBase, (name, node) :: rest => by
    have later := dirs_run sealing parent (childBase + below node) rest
    cases node <;> simp [run, row, Row.isDir, Mount.subdirectories, List.filter_cons, later]

/-- A slice cut in two. -/
theorem take_drop_split {α : Type} (list : List α) {low middle high : Nat} (first : low ≤ middle)
    (second : middle ≤ high) :
    (list.drop low).take (high - low) = (list.drop low).take (middle - low) ++ (list.drop middle).take (high - middle) := by
  have size : high - low = (middle - low) + (high - middle) := by omega
  have start : low + (middle - low) = middle := by omega
  rw [size, List.take_add, List.drop_drop, start]

/-- What a visit that succeeds establishes about one entry: the entry is a
canonical node's, rebuilt from the table, with everything below the node
laid out from `next` up to the position returned. -/
def Visited (table : List Row) (fuel position : Nat) (entry : Row) (next stop : Nat) : Prop :=
  ∃ node, rebuildAt table fuel position = some node ∧
    entry = row (sealOf table) entry.parent entry.name next node ∧
    (table.drop next).take (stop - next) = descend (sealOf table) position next node ∧
    stop = next + below node ∧ stop ≤ table.length ∧ Tree.Canonical node

/-- A run whose every visit establishes `Visited` is the run of a list of
canonical nodes, with their subtrees laid out one after another. -/
theorem walkRows_sound {table : List Row} {self fuel : Nat} {visit : Nat → Row → Nat → Option Nat}
    (each : ∀ position entry next stop, table[position]? = some entry → visit position entry next = some stop →
      next ≤ table.length → Visited table fuel position entry next stop) :
    ∀ (rows : List Row) (position next stop : Nat),
      (∀ offset, offset < rows.length → table[position + offset]? = rows[offset]?) →
      (∀ child ∈ rows, child.parent = self) → walkRows visit position next rows = some stop →
      next ≤ table.length →
      ∃ entries, rows = run (sealOf table) self next entries ∧
        (table.drop next).take (stop - next) = blocks (sealOf table) position next entries ∧
        stop = next + inner entries ∧ stop ≤ table.length ∧ (∀ item ∈ entries, Tree.Canonical item.2) ∧
        ∀ earlier item later, entries = earlier ++ item :: later →
          rebuildAt table fuel (position + earlier.length) = some item.2
  | [], position, next, stop, _, _, walked, bound => by
    simp only [walkRows, Option.some.injEq] at walked
    subst walked
    exact ⟨[], rfl, by simp [blocks], by simp [inner], bound, by simp, by simp⟩
  | entry :: rest, position, next, stop, found, parents, walked, bound => by
    simp only [walkRows] at walked
    cases visited : visit position entry next with
    | none => simp [visited] at walked
    | some after =>
      simp only [visited] at walked
      obtain ⟨node, built, shape, block, size, inside, canonical⟩ :=
        each position entry next after (by simpa using found 0 (by simp)) visited bound
      obtain ⟨entries, runs, blocksAt, total, insideAll, canonicalAll, rebuilt⟩ :=
        walkRows_sound each rest (position + 1) after stop
          (fun offset small => by
            have := found (offset + 1) (by simpa using small)
            simpa [Nat.add_assoc, Nat.add_comm 1] using this)
          (fun child member => parents child (List.mem_cons_of_mem _ member)) walked inside
      refine ⟨(entry.name, node) :: entries, ?_, ?_, ?_, insideAll, ?_, ?_⟩
      · have parent := parents entry List.mem_cons_self
        rw [parent] at shape
        simp only [run]
        rw [← size, ← runs, ← shape]
      · simp only [blocks]
        rw [← size, ← blocksAt, ← block]
        exact take_drop_split table (by omega) (by omega)
      · simp only [inner]
        omega
      · intro item member
        rcases List.mem_cons.mp member with first | later
        · rw [first]
          exact canonical
        · exact canonicalAll item later
      · intro earlier item later split
        cases earlier with
        | nil =>
          simp only [List.nil_append, List.cons.injEq] at split
          rw [← split.1]
          simpa using built
        | cons head tail =>
          simp only [List.cons_append, List.cons.injEq] at split
          have := rebuilt tail item later split.2
          simpa [Nat.add_assoc, Nat.add_comm 1] using this

/-- A visit that succeeds on a table whose sealed-file ids agree
establishes `Visited`. -/
theorem walkBelow_sound {table : List Row} (agree : ∀ entry ∈ table, reseal (sealOf table) entry = entry) :
    ∀ (fuel position : Nat) (entry : Row) (next stop : Nat), table[position]? = some entry →
      walkBelow table fuel position entry next = some stop → next ≤ table.length →
      Visited table fuel position entry next stop := by
  intro fuel
  induction fuel with
  | zero =>
    intro position entry next stop _ walked
    simp [walkBelow] at walked
  | succ fuel ih =>
    intro position entry next stop found walked bound
    have own := agree entry (List.mem_of_getElem? found)
    obtain ⟨parent, name, payload⟩ := entry
    cases payload with
    | file executable size content sealed =>
      simp only [walkBelow, Option.some.injEq] at walked
      subst walked
      simp only [reseal, Row.mk.injEq, Payload.file.injEq, true_and] at own
      exact ⟨.file executable size content, by simp [rebuildAt, found], by simp [row, own], by simp [descend],
        by simp [below], bound, .file executable size content⟩
    | symlink target =>
      simp only [walkBelow, Option.some.injEq] at walked
      subst walked
      exact ⟨.symlink target, by simp [rebuildAt, found], by simp [row], by simp [descend], by simp [below],
        bound, .symlink target⟩
    | dir first count links =>
      simp only [walkBelow] at walked
      split at walked
      · next passed =>
        obtain ⟨start, checked⟩ := passed
        subst start
        simp only [runChecked, Bool.and_eq_true, beq_iff_eq, List.all_eq_true, decide_eq_true_eq] at checked
        obtain ⟨⟨⟨length, eachChild⟩, ascending⟩, linked⟩ := checked
        have inside : first + count ≤ table.length := by
          simp only [List.length_take, List.length_drop] at length
          omega
        obtain ⟨entries, runs, blocksAt, total, insideAll, canonicalAll, rebuilt⟩ :=
          walkRows_sound (self := position) (ih) ((table.drop first).take count) first (first + count) stop
            (fun offset small => by
              rw [length] at small
              simp [small])
            (fun child member => (eachChild child member).1) walked inside
        have counted : entries.length = count := by
          have := congrArg List.length runs
          rw [length_run, length] at this
          exact this.symm
        subst counted
        have children := traverse_range (fun child =>
            match table[child]?, rebuildAt table fuel child with
            | some childEntry, some node => some (childEntry.name, node)
            | _, _ => none) entries first (by
          intro earlier item later split
          have place : earlier.length < ((table.drop first).take entries.length).length := by
            rw [length, split]
            simp
          have childFound : table[first + earlier.length]? =
              some (row (sealOf table) position item.1 (first + entries.length + inner earlier) item.2) := by
            have := (List.getElem?_take (l := table.drop first) (i := entries.length) (j := earlier.length))
            rw [List.getElem?_drop] at this
            rw [length] at place
            simp only [place, ↓reduceIte] at this
            rw [← this, runs, split, run_append]
            exact getElem?_after _ _ _ (length_run _ _ _ _)
          simp [childFound, rebuilt earlier item later split, name_row])
        refine ⟨.dir entries, by simp [rebuildAt, found]; exact children, ?_, ?_, ?_, insideAll, ?_⟩
        · have dirs := congrArg (fun rows => (rows.filter Row.isDir).length) runs
          simp only [dirs_run] at dirs
          simp [row, linked, dirs]
        · rw [descend, ← runs, ← blocksAt]
          have := take_drop_split table (low := first) (middle := first + entries.length) (high := stop)
            (by omega) (by omega)
          rw [Nat.add_sub_cancel_left] at this
          exact this
        · simp only [below]
          omega
        · have names := congrArg (List.map fun child : Row => child.name) runs
          rw [names_run] at names
          refine .dir entries ?_ ?_ fun childName child member => canonicalAll (childName, child) member
          · rw [names] at ascending
            exact List.pairwise_map.mp ascending
          · intro childName child member
            have listed : childName ∈ entries.map (·.1) := List.mem_map.mpr ⟨(childName, child), member, rfl⟩
            rw [← names] at listed
            obtain ⟨found, inRun, same⟩ := List.mem_map.mp listed
            rw [← same]
            exact (eachChild found inRun).2
      · cases walked

/-- Checks 5 and 6 are sound: a table that passes is the table of the
canonical tree `rebuild` gives. -/
theorem laidOut_sound {table : List Row} (laid : laidOut table = true) (agree : sealedAgree table = true) :
    ∃ tree, rebuild table = some tree ∧ Tree.Canonical tree ∧ flatten (sealOf table) tree = table := by
  have agreeing : ∀ entry ∈ table, reseal (sealOf table) entry = entry := by
    intro entry member
    simpa using List.all_eq_true.mp agree entry member
  cases table with
  | nil => simp [laidOut] at laid
  | cons root rest =>
    simp only [laidOut, Bool.and_eq_true, beq_iff_eq] at laid
    obtain ⟨⟨parent, name⟩, walked⟩ := laid
    obtain ⟨tree, built, shape, block, _, _, canonical⟩ :=
      walkBelow_sound agreeing (root :: rest).length 0 root 1 (root :: rest).length rfl walked (by simp)
    refine ⟨tree, built, canonical, ?_⟩
    rw [parent, name] at shape
    simp only [List.drop_succ_cons, List.drop_zero, List.length_cons, Nat.add_sub_cancel, List.take_length] at block
    rw [flatten, ← block, ← shape]

/-- Every entry of a tree's table holds the sealed-file id the table was
made with. -/
theorem reseal_flatten (sealing : ContentRef → Digest) (tree : Node) :
    ∀ entry ∈ flatten sealing tree, reseal sealing entry = entry := by
  intro entry member
  rw [← flatten_reseal sealing sealing tree] at member
  obtain ⟨source, _, rfl⟩ := List.mem_map.mp member
  obtain ⟨sourceParent, sourceName, sourcePayload⟩ := source
  cases sourcePayload <;> rfl

/-- A visit of a canonical node's entry, with the node's subtree placed at
the next free position, succeeds and returns the position after the
subtree. -/
theorem walkBelow_complete {sealing : ContentRef → Digest} {table : List Row} (node : Node) :
    ∀ (fuel position parent : Nat) (name : Bytes) (next : Nat), below node < fuel → Tree.Canonical node →
      Placed sealing table position next node →
      walkBelow table fuel position (row sealing parent name next node) next = some (next + below node) := by
  induction node using Tree.Node.induct with
  | file executable size content =>
    intro fuel position parent name next enough _ _
    cases fuel with
    | zero => omega
    | succ fuel => simp [walkBelow, row, below]
  | symlink target =>
    intro fuel position parent name next enough _ _
    cases fuel with
    | zero => omega
    | succ fuel => simp [walkBelow, row, below]
  | dir entries ih =>
    intro fuel position parent name next enough canonical placed
    cases fuel with
    | zero => omega
    | succ fuel =>
      have slice := slice_of_placed placed
      have checked : runChecked table position next entries.length (2 + Mount.subdirectories entries) = true := by
        simp only [runChecked, slice, length_run, names_run, dirs_run, beq_self_eq_true, Bool.and_true,
          Bool.true_and, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq, beq_iff_eq]
        refine ⟨fun child member => ⟨parent_run _ _ _ _ child member, ?_⟩, List.pairwise_map.mpr canonical.sorted⟩
        have listed : child.name ∈ (run sealing position (next + entries.length) entries).map
            fun found : Row => found.name := List.mem_map.mpr ⟨child, member, rfl⟩
        rw [names_run] at listed
        obtain ⟨item, inEntries, same⟩ := List.mem_map.mp listed
        rw [← same]
        exact (canonical.entry (n := item.1) (x := item.2) inEntries).1
      have rows : ∀ later earlier : List (Bytes × Node), entries = earlier ++ later →
          walkRows (walkBelow table fuel) (next + earlier.length) (next + entries.length + inner earlier)
            (run sealing position (next + entries.length + inner earlier) later) =
              some (next + entries.length + inner entries) := by
        intro later
        induction later with
        | nil =>
          intro earlier split
          rw [List.append_nil] at split
          rw [split]
          rfl
        | cons head tail ihTail =>
          obtain ⟨childName, child⟩ := head
          intro earlier split
          have size : entries.length = earlier.length + (tail.length + 1) := by simp [split]
          have childPlaced := (child_placed (split ▸ placed)).2
          have smaller := below_child earlier tail childName child
          rw [← split] at smaller
          have visited := ih childName child (by rw [split]; simp) fuel (next + earlier.length) position childName
            _ (by omega) (canonical.entry (n := childName) (x := child) (by rw [split]; simp)).2 childPlaced
          have further := ihTail (earlier ++ [(childName, child)]) (by simp [split])
          simp only [List.length_append, List.length_cons, List.length_nil, inner_append, inner] at further
          have position' : next + (earlier.length + (0 + 1)) = next + earlier.length + 1 := by omega
          have base' : next + entries.length + (inner earlier + (below child + 0)) =
              next + (earlier.length + (tail.length + 1)) + inner earlier + below child := by omega
          rw [position', base'] at further
          simp only [run, walkRows]
          rw [size, visited]
          rw [size] at further
          exact further
      have all := rows entries [] rfl
      simp only [List.length_nil, inner, Nat.add_zero] at all
      simp only [walkBelow, row, checked, and_self, ↓reduceIte, slice, below]
      rw [all, Nat.add_assoc]

/-- Checks 5 and 6 are complete: the table of a canonical tree passes. -/
theorem laidOut_complete (sealing : ContentRef → Digest) {tree : Node} (canonical : Tree.Canonical tree) :
    laidOut (flatten sealing tree) = true ∧
      ∀ entry ∈ flatten sealing tree, reseal sealing entry = entry := by
  refine ⟨?_, reseal_flatten sealing tree⟩
  have walked := walkBelow_complete (sealing := sealing)
    (table := row sealing 0 [] 1 tree :: descend sealing 0 1 tree) tree (1 + below tree) 0 0 [] 1 (by omega)
    canonical ⟨[row sealing 0 [] 1 tree], [], by simp, rfl⟩
  have size : (row sealing 0 [] 1 tree :: descend sealing 0 1 tree).length = 1 + below tree := by
    rw [List.length_cons, length_descend]
    omega
  have root : (row sealing 0 [] 1 tree).parent = 0 ∧ (row sealing 0 [] 1 tree).name = [] := by
    cases tree <;> exact ⟨rfl, rfl⟩
  simp only [flatten, laidOut, size, walked, root.1, root.2, beq_self_eq_true, Bool.and_self]

/-! ## The equivalence -/

/-- The direct checks accept exactly the buffers `validate` accepts. -/
theorem checks_iff (bytes : Bytes) : checks bytes = true ↔ (validate bytes).isSome = true := by
  unfold checks validate
  cases decoded : decode bytes with
  | none => simp
  | some table =>
    simp only [Bool.and_eq_true]
    constructor
    · intro ⟨⟨exact, laid⟩, agree⟩
      obtain ⟨same, fit⟩ := (bytesExact_iff bytes table).mp exact
      obtain ⟨tree, rebuilt, canonical, flat⟩ := laidOut_sound laid agree
      simp [rebuilt, (Tree.canonical_iff tree).mpr canonical, flat, same, fit]
    · intro accepted
      cases rebuilt : rebuild table with
      | none => simp [rebuilt] at accepted
      | some tree =>
        simp only [rebuilt] at accepted
        split at accepted
        · next holds =>
          obtain ⟨canonical, flat, same, fit⟩ := holds
          have passes := laidOut_complete (sealOf table) ((Tree.canonical_iff tree).mp canonical)
          rw [flat] at passes
          refine ⟨⟨(bytesExact_iff bytes table).mpr ⟨same, fit⟩, passes.1⟩, ?_⟩
          exact List.all_eq_true.mpr fun entry member => by simpa using passes.2 entry member
        · simp at accepted

/-- A buffer that passes the direct checks has a valid index: every theorem
about a validated index holds of it. -/
theorem checks_valid {bytes : Bytes} (passed : checks bytes = true) :
    ∃ index, validate bytes = some index ∧ Valid index ∧ index.bytes = bytes := by
  obtain ⟨index, accepted⟩ := Option.isSome_iff_exists.mp ((checks_iff bytes).mp passed)
  exact ⟨index, accepted, validate_valid accepted⟩

/-- For a valid index, entry 0 is a directory (`kind = 3`) if and only if
the index's tree root is a directory. -/
theorem isDirRoot_iff {index : Index} (valid : Valid index) :
    isDirRoot index.table = true ↔ ∃ entries, index.tree = .dir entries := by
  rw [valid.table]
  cases index.tree with
  | file executable size content => simp [flatten, isDirRoot, row, Row.isDir]
  | symlink target => simp [flatten, isDirRoot, row, Row.isDir]
  | dir entries => simp [flatten, isDirRoot, row, Row.isDir]

/-- A buffer that passes `checksMount` has a valid index whose root is a
directory (`entry[0].kind = 3`). -/
theorem checksMount_valid {bytes : Bytes} (passed : checksMount bytes = true) :
    ∃ index, validate bytes = some index ∧ Valid index ∧ index.bytes = bytes ∧
      ∃ entries, index.tree = .dir entries := by
  unfold checksMount at passed
  cases decoded : decode bytes with
  | none => simp [decoded] at passed
  | some table =>
    simp only [decoded, Bool.and_eq_true] at passed
    have base : checks bytes = true := by
      simp [checks, decoded, passed.1.1.1, passed.1.1.2, passed.1.2]
    obtain ⟨index, accepted, valid, sameBytes⟩ := checks_valid base
    have sameTable : index.table = table := by
      have h := valid.decoded
      rw [sameBytes, decoded] at h
      exact (Option.some.inj h).symm
    have dirRoot : ∃ entries, index.tree = .dir entries :=
      (isDirRoot_iff valid).mp (sameTable ▸ passed.2)
    exact ⟨index, accepted, valid, sameBytes, dirRoot⟩

end Terrane.Format.Index
