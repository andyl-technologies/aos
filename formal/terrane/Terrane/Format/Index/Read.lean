import Terrane.Format.Index

/-!
# Reading the structural index

The readers `terrane-fuse` answers metadata requests with. Each takes a
validated index (`Format.Index.validate`) and an entry's position in the
table, and answers from that entry and, for a directory, from the run it
names. None reads an object store, a tree node, or a manifest.

* `attrOf`: the entry's attributes.
* `readlink`: a link's target.
* `sealedOf`: the id of a file's sealed file.
* `readdir`: a directory's names and kinds, in ascending name order.
* `lookupChild`: the position of the child with a name, by binary search in
  the directory's run (`search`).
* `locate`: the position of the entry at a path, from entry 0.

An entry *shows* a node (`Index.Shows`) when it is that node's entry and the
node's subtree is laid out where the entry says. Entry 0 shows the tree, and
every reader, given an entry that shows a node, answers as the tree does at
that node.

The readers are total: given any position, in the table or not, they answer
or return nothing, and they consult no position outside the table. A reader
handed a position that no path leads to still reads an entry `validate`
checked (`decode_record`), which is some node's entry (`shows_all`), with
its name and target inside the arena (`row_text_in_arena`) and its run
inside the table (`row_run_in_table`). A wrong mapping from inode number to
position can make a reader answer about the wrong node of the tree; it
cannot make a reader leave the buffer or loop.

## Theorems

* `shows_root`, `locate_some`, `locate_none`: entry 0 is the root, and
  walking a path through the table finds exactly the tree's node there.
* `attrOf_shows`, `readlink_shows`, `readdir_shows`, `sealedOf_shows`,
  `lookupChild_some`, `lookupChild_none`: every reader answers as the tree
  does (`Mount.attr`, `Mount.listing`, `Tree.child`).
* `search_sound`, `search_complete`: the binary search finds a name exactly
  when the run holds it.
* `record_in_bounds`, `decode_record`: every entry's record lies inside the
  buffer and is the one `validate` decoded.
* `record_of_encode`, `arena_of_encode`, `text_in_arena`: where a table's
  bytes hold each entry's record and text.
* `entry_shows`, `shows_all`: every position in the table, reachable by a
  path or not, holds the entry of a node of the tree.
* `row_text_in_arena`: every entry's name and target lie inside the arena.
* `row_run_in_table`, `run_in_bounds`: every directory entry's run lies
  inside the table and after the entry.
* `row_parent_in_table`: every entry's parent is an earlier entry, and the
  root's is itself.
-/

namespace Terrane.Format.Index

open Mount (FileKind Attr)

/-! ## Readers -/

/-- Entry `entry` of the index is `node`. -/
def Index.Shows (index : Index) (entry : Nat) (node : Node) : Prop :=
  Format.Index.Shows index.sealing index.table entry node

/-- The attributes of an entry. -/
def attrOf (index : Index) (entry : Nat) : Option Attr :=
  index.table[entry]?.map (·.payload.attr)

/-- The target of a link entry. -/
def readlink (index : Index) (entry : Nat) : Option Bytes :=
  match index.table[entry]? with
  | some ⟨_, _, .symlink target⟩ => some target
  | _ => none

/-- The sealed-file id of a file entry. -/
def sealedOf (index : Index) (entry : Nat) : Option Digest :=
  match index.table[entry]? with
  | some ⟨_, _, .file _ _ _ sealed⟩ => some sealed
  | _ => none

/-- The run of a directory entry: one slice of the table. -/
def children (index : Index) (entry : Nat) : Option (List Row) :=
  match index.table[entry]? with
  | some ⟨_, _, .dir first count _⟩ => some ((index.table.drop first).take count)
  | _ => none

/-- What reading a directory entry returns: `.`, `..`, then the run's names
and file types. -/
def readdir (index : Index) (entry : Nat) : Option (List (Bytes × FileKind)) :=
  (children index entry).map fun rows =>
    (Surface.dot, .directory) :: (Surface.dotDot, .directory) ::
      rows.map fun child => (child.name, child.payload.attr.kind)

/-- Binary search for `name` among positions `low` up to `high`, where `key`
gives the name at a position and the names ascend. -/
def search (key : Nat → Option Bytes) (name : Bytes) (low high : Nat) : Option Nat :=
  if _ : low < high then
    match key ((low + high) / 2) with
    | none => none
    | some other =>
      if name = other then some ((low + high) / 2)
      else if name < other then search key name low ((low + high) / 2)
      else search key name ((low + high) / 2 + 1) high
  else none
termination_by high - low
decreasing_by all_goals omega

/-- The index of the child with a given name under a directory entry: a
binary search in the entry's run. -/
def lookupChild (index : Index) (entry : Nat) (name : Bytes) : Option Nat :=
  match index.table[entry]? with
  | some ⟨_, _, .dir first count _⟩ =>
    (search (fun position => ((index.table.drop first).take count)[position]?.map (·.name)) name 0 count).map
      (first + ·)
  | _ => none

/-- The entry at a path below an entry: one `lookupChild` per name. -/
def walk (index : Index) : Nat → Path → Option Nat
  | entry, [] => some entry
  | entry, name :: rest =>
    match lookupChild index entry name with
    | some child => walk index child rest
    | none => none

/-- The entry at a path from the root. -/
def locate (index : Index) (path : Path) : Option Nat :=
  walk index 0 path

/-- What the search finds is in range and has the name. -/
theorem search_sound (names : List Bytes) (name : Bytes) : ∀ span low high : Nat, high - low ≤ span →
    ∀ position, search (fun at_ => names[at_]?) name low high = some position →
      low ≤ position ∧ position < high ∧ names[position]? = some name
  | 0, low, high, small, position, found => by
    rw [search] at found
    have : ¬low < high := by omega
    simp [this] at found
  | span + 1, low, high, small, position, found => by
    rw [search] at found
    split at found
    · split at found
      · cases found
      · next other middle =>
        split at found
        · next same =>
          simp only [Option.some.injEq] at found
          subst found
          exact ⟨by omega, by omega, by rw [middle, same]⟩
        · split at found
          · obtain ⟨above, under, named⟩ :=
              search_sound names name span low ((low + high) / 2) (by omega) position found
            exact ⟨above, by omega, named⟩
          · obtain ⟨above, under, named⟩ :=
              search_sound names name span ((low + high) / 2 + 1) high (by omega) position found
            exact ⟨by omega, under, named⟩
    · cases found

/-- Among ascending names, a search that finds nothing means the name is at
no position in range. -/
theorem search_complete {names : List Bytes} (sorted : names.Pairwise (· < ·)) (name : Bytes) :
    ∀ span low high : Nat, high - low ≤ span → high ≤ names.length →
      search (fun at_ => names[at_]?) name low high = none →
      ∀ position, low ≤ position → position < high → names[position]? ≠ some name
  | 0, low, high, small, _, _, position, above, under => by omega
  | span + 1, low, high, small, inside, missing, position, above, under => by
    have ascending := List.pairwise_iff_getElem.mp sorted
    rw [search] at missing
    split at missing
    · next nonempty =>
      have middleInside : (low + high) / 2 < names.length := by omega
      have here : names[(low + high) / 2]? = some names[(low + high) / 2] := List.getElem?_eq_getElem middleInside
      simp only [here] at missing
      intro held
      obtain ⟨positionInside, value⟩ := List.getElem?_eq_some_iff.mp held
      split at missing
      · cases missing
      · next differs =>
        split at missing
        · next less =>
          by_cases left : position < (low + high) / 2
          · exact search_complete sorted name span low ((low + high) / 2) (by omega) (by omega) missing
              position above left held
          · by_cases same : position = (low + high) / 2
            · subst same
              exact differs value.symm
            · have order := ascending ((low + high) / 2) position middleInside positionInside (by omega)
              rw [value] at order
              exact List.lt_asymm order less
        · next notLess =>
          by_cases right : (low + high) / 2 < position
          · exact search_complete sorted name span ((low + high) / 2 + 1) high (by omega) inside missing
              position (by omega) under held
          · by_cases same : position = (low + high) / 2
            · subst same
              exact differs value.symm
            · have order := ascending position ((low + high) / 2) positionInside middleInside (by omega)
              rw [value] at order
              exact notLess order
    · omega

/-- The item at a position splits the list around it. -/
theorem split_at {α : Type} : ∀ {list : List α} {position : Nat} {item : α}, list[position]? = some item →
    ∃ earlier later, list = earlier ++ item :: later ∧ earlier.length = position
  | [], _, _, found => by simp at found
  | head :: rest, 0, item, found => by
    simp only [List.getElem?_cons_zero, Option.some.injEq] at found
    exact ⟨[], rest, by simp [found], rfl⟩
  | head :: rest, position + 1, item, found => by
    simp only [List.getElem?_cons_succ] at found
    obtain ⟨earlier, later, split, length⟩ := split_at found
    exact ⟨head :: earlier, later, by simp [split], by simp [length]⟩

/-- The root is entry 0. -/
theorem shows_root {index : Index} (valid : Valid index) : index.Shows 0 index.tree := by
  have root := shows_flatten index.sealing index.tree
  rw [← valid.table] at root
  exact root

/-- An entry reports its node's attributes. -/
theorem attrOf_shows {index : Index} {entry : Nat} {node : Node} (shows : index.Shows entry node) :
    attrOf index entry = some (Mount.attr node) := by
  obtain ⟨parent, name, first, found, _⟩ := shows
  simp [attrOf, found, attr_row]

/-- A link's target; nothing for another node. -/
def targetOf : Node → Option Bytes
  | .symlink target => some target
  | _ => none

/-- A file's content reference; nothing for another node. -/
def referenceOf : Node → Option ContentRef
  | .file _ _ content => some content
  | _ => none

/-- A directory's listing as the mount gives it; nothing for another node. -/
def listingOf : Node → Option (List (Bytes × FileKind))
  | .dir entries => some (Mount.listing (.dir entries))
  | _ => none

/-- A link entry gives its target, and no other entry gives one. -/
theorem readlink_shows {index : Index} {entry : Nat} {node : Node} (shows : index.Shows entry node) :
    readlink index entry = targetOf node := by
  obtain ⟨parent, name, first, found, _⟩ := shows
  cases node <;> simp [readlink, found, row, targetOf]

/-- A file entry gives the sealed-file id the index records for the file's
content, and no other entry gives one. -/
theorem sealedOf_shows {index : Index} {entry : Nat} {node : Node} (shows : index.Shows entry node) :
    sealedOf index entry = (referenceOf node).map index.sealing := by
  obtain ⟨parent, name, first, found, _⟩ := shows
  cases node <;> simp [sealedOf, found, row, referenceOf]

/-- A directory entry's run lies inside the table and has one entry per
child. -/
theorem run_in_bounds {index : Index} {entry : Nat} {entries : List (Bytes × Node)}
    (shows : index.Shows entry (.dir entries)) :
    ∃ rows, children index entry = some rows ∧ rows.length = entries.length := by
  obtain ⟨parent, name, first, found, placed⟩ := shows
  refine ⟨(index.table.drop first).take entries.length, by simp only [children, found, row], ?_⟩
  rw [slice_of_placed placed, length_run]

/-- A directory entry lists what the mount lists for its node, in the same
order; any other entry lists nothing. -/
theorem readdir_shows {index : Index} {entry : Nat} {node : Node} (shows : index.Shows entry node) :
    readdir index entry = listingOf node := by
  obtain ⟨parent, name, first, found, placed⟩ := shows
  cases node with
  | file executable size content => simp [readdir, children, found, row, listingOf]
  | symlink target => simp [readdir, children, found, row, listingOf]
  | dir entries =>
    simp only [readdir, children, found, row, slice_of_placed placed, Option.map_some, kinds_run,
      Mount.listing, listingOf]

/-- A name the lookup finds is a child of the node, and the entry found is
that child. -/
theorem lookupChild_some {index : Index} {entry found : Nat} {node : Node} {name : Bytes}
    (shows : index.Shows entry node) (canonical : Tree.Canonical node)
    (hit : lookupChild index entry name = some found) :
    ∃ child, Tree.child node name = some child ∧ index.Shows found child := by
  obtain ⟨parent, own, first, here, placed⟩ := shows
  cases node with
  | file executable size content => simp [lookupChild, here, row] at hit
  | symlink target => simp [lookupChild, here, row] at hit
  | dir entries =>
    simp only [lookupChild, here, row, slice_of_placed placed] at hit
    have keys : (fun position : Nat =>
        ((run index.sealing entry (first + entries.length) entries)[position]?).map fun child : Row => child.name) =
        fun position : Nat => (entries.map (·.1))[position]? := by
      funext position
      rw [← names_run index.sealing entry (first + entries.length) entries, List.getElem?_map]
    simp only [keys] at hit
    cases searched : search (fun position => (entries.map (·.1))[position]?) name 0 entries.length with
    | none =>
      rw [searched] at hit
      exact absurd hit (by simp)
    | some position =>
      simp only [searched, Option.map_some, Option.some.injEq] at hit
      obtain ⟨_, _, named⟩ := search_sound (entries.map (·.1)) name _ 0 entries.length (Nat.le_refl _)
        position searched
      rw [List.getElem?_map] at named
      cases item : entries[position]? with
      | none => simp [item] at named
      | some pair =>
        obtain ⟨childName, child⟩ := pair
        simp only [item, Option.map_some, Option.some.injEq] at named
        subst named
        obtain ⟨earlier, later, split, length⟩ := split_at item
        subst split
        obtain ⟨childFirst, childFound, childPlaced⟩ := shows_child placed
        subst hit
        subst length
        exact ⟨child, Tree.find_of_mem canonical.sorted (by simp),
          entry, childName, childFirst, childFound, childPlaced⟩

/-- A name the lookup does not find is not a child of the node. -/
theorem lookupChild_none {index : Index} {entry : Nat} {node : Node} {name : Bytes}
    (shows : index.Shows entry node) (canonical : Tree.Canonical node)
    (miss : lookupChild index entry name = none) : Tree.child node name = none := by
  obtain ⟨parent, own, first, here, placed⟩ := shows
  cases node with
  | file executable size content => rfl
  | symlink target => rfl
  | dir entries =>
    simp only [lookupChild, here, row, slice_of_placed placed] at miss
    have keys : (fun position : Nat =>
        ((run index.sealing entry (first + entries.length) entries)[position]?).map fun child : Row => child.name) =
        fun position : Nat => (entries.map (·.1))[position]? := by
      funext position
      rw [← names_run index.sealing entry (first + entries.length) entries, List.getElem?_map]
    simp only [keys] at miss
    simp only [Option.map_eq_none_iff] at miss
    have sorted : (entries.map (·.1)).Pairwise (· < ·) := List.pairwise_map.mpr canonical.sorted
    have absent := search_complete sorted name _ 0 entries.length (Nat.le_refl _) (by simp) miss
    refine Tree.find_eq_none fun item member same => ?_
    obtain ⟨position, at_⟩ := List.mem_iff_getElem?.mp member
    have inside : position < entries.length := (List.getElem?_eq_some_iff.mp at_).1
    exact absent position (Nat.zero_le _) inside (by rw [List.getElem?_map, at_, Option.map_some, same])

/-- An entry the walk reaches is the tree's node at that path. -/
theorem walk_some {index : Index} : ∀ (path : Path) (entry : Nat) (node : Node),
    index.Shows entry node → Tree.Canonical node → ∀ found, walk index entry path = some found →
      ∃ target, Tree.lookup node path = some target ∧ index.Shows found target ∧ Tree.Canonical target
  | [], entry, node, shows, canonical, found, reached => by
    simp only [walk, Option.some.injEq] at reached
    subst reached
    exact ⟨node, rfl, shows, canonical⟩
  | name :: rest, entry, node, shows, canonical, found, reached => by
    simp only [walk] at reached
    cases step : lookupChild index entry name with
    | none => simp [step] at reached
    | some next =>
      simp only [step] at reached
      obtain ⟨child, isChild, childShows⟩ := lookupChild_some shows canonical step
      have childCanonical : Tree.Canonical child := by
        cases node with
        | file executable size content => simp [Tree.child] at isChild
        | symlink target => simp [Tree.child] at isChild
        | dir entries => exact canonical.find isChild
      obtain ⟨target, at_, targetShows, targetCanonical⟩ :=
        walk_some rest next child childShows childCanonical found reached
      exact ⟨target, by simp [Tree.lookup, isChild, at_], targetShows, targetCanonical⟩

/-- A path the walk cannot follow names no node of the tree. -/
theorem walk_none {index : Index} : ∀ (path : Path) (entry : Nat) (node : Node),
    index.Shows entry node → Tree.Canonical node → walk index entry path = none →
      Tree.lookup node path = none
  | [], _, _, _, _, stuck => by simp [walk] at stuck
  | name :: rest, entry, node, shows, canonical, stuck => by
    simp only [walk] at stuck
    cases step : lookupChild index entry name with
    | none => simp [Tree.lookup, lookupChild_none shows canonical step]
    | some next =>
      simp only [step] at stuck
      obtain ⟨child, isChild, childShows⟩ := lookupChild_some shows canonical step
      have childCanonical : Tree.Canonical child := by
        cases node with
        | file executable size content => simp [Tree.child] at isChild
        | symlink target => simp [Tree.child] at isChild
        | dir entries => exact canonical.find isChild
      simp [Tree.lookup, isChild, walk_none rest next child childShows childCanonical stuck]

/-- A path the index locates names a node of the tree, and the entry found
is that node. -/
theorem locate_some {index : Index} (valid : Valid index) {path : Path} {found : Nat}
    (reached : locate index path = some found) :
    ∃ target, Tree.lookup index.tree path = some target ∧ index.Shows found target :=
  let ⟨target, at_, shows, _⟩ := walk_some path 0 index.tree (shows_root valid) valid.canonical found reached
  ⟨target, at_, shows⟩

/-- A path the index does not locate names no node of the tree. -/
theorem locate_none {index : Index} (valid : Valid index) {path : Path} (stuck : locate index path = none) :
    Tree.lookup index.tree path = none :=
  walk_none path 0 index.tree (shows_root valid) valid.canonical stuck

/-! ## Bounds -/

/-- An entry that is a node is inside the table. -/
theorem shows_in_table {index : Index} {entry : Nat} {node : Node} (shows : index.Shows entry node) :
    entry < index.table.length := by
  obtain ⟨parent, name, first, found, _⟩ := shows
  exact (List.getElem?_eq_some_iff.mp found).1

/-- Every entry's 104 bytes lie inside the buffer. -/
theorem record_in_bounds {index : Index} (valid : Valid index) {entry : Nat} (inside : entry < index.table.length) :
    headerSize + rowSize * (entry + 1) ≤ index.bytes.length := by
  rw [valid.bytes]
  simp only [encode, List.length_append, length_magic, length_header, length_encodeRows, headerSize, rowSize,
    List.length_replicate]
  omega

/-- Every entry is the one `validate` decoded from its record, with a name
and target inside the arena: a reader that takes an entry of the table reads
only bytes `validate` checked. -/
theorem decode_record {index : Index} (valid : Valid index) {entry : Nat} (inside : entry < index.table.length) :
    ∃ arenaBytes, decodeRow arenaBytes (record index.bytes entry) = index.table[entry]? := by
  have decoded := valid.decoded
  unfold decode at decoded
  split at decoded
  · split at decoded
    · obtain ⟨length, each⟩ := traverse_get _ _ _ _ decoded
      exact ⟨_, by simpa using each entry (by omega)⟩
    · cases decoded
  · cases decoded

/-- The record of an entry in a table's bytes is the entry's own 104
bytes, written with the arena offset its name has. -/
theorem record_of_encode {table earlier later : List Row} {entry : Row} (split : table = earlier ++ entry :: later) :
    record (encode table) earlier.length = encodeRow (arena earlier).length entry := by
  have shape : encode table = (magic ++ pack headerWidths (headerNumbers table) ++ encodeRows 0 earlier) ++
      (encodeRow (0 + (arena earlier).length) entry ++
        (encodeRows (0 + (arena earlier).length + entry.text.length) later ++ (arena table ++
          List.replicate (Nar.pad (headerSize + rowSize * table.length + (arena table).length)) 0))) := by
    rw [encode]
    conv => lhs; arg 2; arg 2; arg 1; rw [split, encodeRows_append]
    simp [encodeRows, List.append_assoc]
  have piece := slice_middle (encodeRow (0 + (arena earlier).length) entry)
    (encodeRows (0 + (arena earlier).length + entry.text.length) later ++ (arena table ++
      List.replicate (Nar.pad (headerSize + rowSize * table.length + (arena table).length)) 0))
    (before := magic ++ pack headerWidths (headerNumbers table) ++ encodeRows 0 earlier)
    (offset := headerSize + rowSize * earlier.length)
    (by simp [length_magic, length_header, length_encodeRows, headerSize]; omega)
  rw [length_encodeRow, ← shape] at piece
  rw [record, piece, Nat.zero_add]

/-- The arena of a table's bytes is the slice the header names. -/
theorem arena_of_encode (table : List Row) :
    ((encode table).drop (headerSize + rowSize * table.length)).take (arena table).length = arena table := by
  unfold encode
  rw [← List.append_assoc, ← List.append_assoc]
  exact slice_middle _ _ (by simp [length_magic, length_header, length_encodeRows, headerSize]; omega)

/-- An entry's name and target are one slice of the arena, starting where
the texts of the entries before it end. -/
theorem text_in_arena {table earlier later : List Row} {entry : Row} (split : table = earlier ++ entry :: later) :
    ((arena table).drop (arena earlier).length).take entry.text.length = entry.text ∧
      (arena earlier).length + entry.text.length ≤ (arena table).length := by
  rw [split, arena_append]
  simp only [arena]
  exact ⟨slice_middle _ _ rfl, by simp⟩

/-! ## Every entry

The theorems above start from an entry some path leads to. These hold of
every position in the table, so a reader given a position by a caller it
cannot trust is still inside the table and the buffer. -/

/-- A position below a directory's children lies below exactly one child. -/
theorem inner_split : ∀ (entries : List (Bytes × Node)) (offset : Nat), offset < inner entries →
    ∃ earlier name child later, entries = earlier ++ (name, child) :: later ∧
      inner earlier ≤ offset ∧ offset < inner earlier + below child
  | [], _, small => by simp [inner] at small
  | (name, child) :: rest, offset, small => by
    by_cases first : offset < below child
    · exact ⟨[], name, child, rest, rfl, by simp [inner], by simpa [inner] using first⟩
    · simp only [inner] at small
      obtain ⟨earlier, otherName, other, later, split, low, high⟩ :=
        inner_split rest (offset - below child) (by omega)
      refine ⟨(name, child) :: earlier, otherName, other, later, by simp [split], ?_, ?_⟩ <;>
        simp only [inner] <;> omega

/-- Where a directory's child is, and where what is below the child starts:
after the directory's run and everything below the children before it. -/
theorem child_placed {sealing : ContentRef → Digest} {table : List Row} {index first : Nat}
    {childName : Bytes} {earlier later : List (Bytes × Node)} {child : Node}
    (placed : Placed sealing table index first (.dir (earlier ++ (childName, child) :: later))) :
    table[first + earlier.length]? = some (row sealing index childName
        (first + (earlier.length + (later.length + 1)) + inner earlier) child) ∧
      Placed sealing table (first + earlier.length) (first + (earlier.length + (later.length + 1)) + inner earlier)
        child := by
  obtain ⟨before, after, whole, length⟩ := placed
  refine ⟨?_, ?_⟩
  · rw [whole]
    simp only [descend, run_append, run, blocks_append, blocks, List.length_append, List.length_cons,
      List.append_assoc, List.cons_append]
    rw [← List.append_assoc]
    exact getElem?_after _ _ _ (by simp [length, length_run])
  · refine ⟨before ++ (run sealing index (first + (earlier ++ (childName, child) :: later).length)
        (earlier ++ (childName, child) :: later) ++
          blocks sealing first (first + (earlier ++ (childName, child) :: later).length) earlier),
      blocks sealing (first + earlier.length + 1)
        (first + (earlier ++ (childName, child) :: later).length + inner earlier + below child) later ++ after,
      ?_, ?_⟩
    · rw [whole]
      simp [descend, blocks_append, blocks, List.append_assoc]
    · simp [length, length_run, length_blocks]
      omega

/-- Every position below a placed node holds the entry of one of the node's
descendants, placed in turn. The entry's parent field is a position at or
after the node and before the entry, and what is below the entry starts
after it. -/
theorem placed_shows {sealing : ContentRef → Digest} {table : List Row} (node : Node) :
    ∀ self base : Nat, self < base → Placed sealing table self base node →
      ∀ position, base ≤ position → position < base + below node →
        ∃ parent name first found, table[position]? = some (row sealing parent name first found) ∧
          Placed sealing table position first found ∧ self ≤ parent ∧ parent < position ∧ position < first := by
  induction node using Tree.Node.induct with
  | file executable size content =>
    intro self base _ _ position low high
    simp only [below] at high
    omega
  | symlink target =>
    intro self base _ _ position low high
    simp only [below] at high
    omega
  | dir entries ih =>
    intro self base above placed position low high
    simp only [below] at high
    by_cases inRun : position < base + entries.length
    · obtain ⟨earlier, later, split, length⟩ :=
        split_at (List.getElem?_eq_getElem (by omega : position - base < entries.length))
      generalize entries[position - base] = item at split
      obtain ⟨childName, child⟩ := item
      subst split
      obtain ⟨found, childPlaced⟩ := child_placed placed
      have here : base + earlier.length = position := by omega
      rw [here] at found childPlaced
      exact ⟨self, childName, _, child, found, childPlaced, Nat.le_refl _, by omega, by omega⟩
    · obtain ⟨earlier, name, child, later, split, lowIn, highIn⟩ :=
        inner_split entries (position - (base + entries.length)) (by omega)
      subst split
      simp only [List.length_append, List.length_cons] at inRun high lowIn highIn
      obtain ⟨parent, childName, first, found, row, deeper, after, before, forward⟩ :=
        ih name child (by simp) (base + earlier.length) _ (by omega) (child_placed placed).2 position
          (by omega) (by omega)
      exact ⟨parent, childName, first, found, row, deeper, by omega, before, forward⟩

/-- Every position in a valid index holds the entry of a node of the tree,
with that node's subtree laid out where the entry says. The run of a
directory entry starts after the entry, and every entry but the root's
names an earlier entry as its parent, so following runs or parents always
ends. -/
theorem entry_shows {index : Index} (valid : Valid index) {entry : Nat} (inside : entry < index.table.length) :
    ∃ parent name first node, index.table[entry]? = some (row index.sealing parent name first node) ∧
      Placed index.sealing index.table entry first node ∧ entry < first ∧
      (if entry = 0 then parent = 0 else parent < entry) := by
  have whole : index.table = row index.sealing 0 [] 1 index.tree :: descend index.sealing 0 1 index.tree :=
    valid.table
  have root : Placed index.sealing index.table 0 1 index.tree :=
    ⟨[row index.sealing 0 [] 1 index.tree], [], by simp [whole], rfl⟩
  by_cases first : entry = 0
  · subst first
    exact ⟨0, [], 1, index.tree, by rw [whole]; rfl, root, by omega, by simp⟩
  · have size : index.table.length = 1 + below index.tree := by
      rw [whole, List.length_cons, length_descend]
      omega
    obtain ⟨parent, name, start, node, found, placed, _, before, forward⟩ :=
      placed_shows index.tree 0 1 (by omega) root entry (by omega) (by omega)
    exact ⟨parent, name, start, node, found, placed, forward, by simp [first, before]⟩

/-- Every position in the table is some node's entry, so every reader
answers there as the tree does at that node. -/
theorem shows_all {index : Index} (valid : Valid index) {entry : Nat} (inside : entry < index.table.length) :
    ∃ node, index.Shows entry node := by
  obtain ⟨parent, name, first, node, found, placed, _⟩ := entry_shows valid inside
  exact ⟨node, parent, name, first, found, placed⟩

/-- Every directory entry's run lies inside the table and after the entry,
whether or not a path leads to the entry. -/
theorem row_run_in_table {index : Index} (valid : Valid index) {entry parent first count links : Nat}
    {name : Bytes} (here : index.table[entry]? = some ⟨parent, name, .dir first count links⟩) :
    entry < first ∧ first + count ≤ index.table.length := by
  obtain ⟨otherParent, otherName, start, node, found, placed, forward, _⟩ :=
    entry_shows valid (List.getElem?_eq_some_iff.mp here).1
  rw [here] at found
  cases node with
  | file executable size content => simp [row] at found
  | symlink target => simp [row] at found
  | dir entries =>
    simp only [row, Option.some.injEq, Row.mk.injEq, Payload.dir.injEq] at found
    obtain ⟨before, after, split, length⟩ := placed
    have size := congrArg List.length split
    simp only [List.length_append, length_descend, below] at size
    omega

/-- Every entry but the root's names an earlier entry as its parent, and
the root's names itself. -/
theorem row_parent_in_table {index : Index} (valid : Valid index) {entry : Nat} {found : Row}
    (here : index.table[entry]? = some found) : if entry = 0 then found.parent = 0 else found.parent < entry := by
  obtain ⟨parent, name, first, node, shown, _, _, earlier⟩ :=
    entry_shows valid (List.getElem?_eq_some_iff.mp here).1
  rw [here] at shown
  have same : found.parent = parent := by
    cases node <;> simp only [row, Option.some.injEq] at shown <;> rw [shown]
  rw [same]
  exact earlier

/-- Every entry's name and target lie inside the arena of the buffer, at
the offset its record holds: the record is the entry's canonical 104 bytes
for the offset where the texts of the entries before it end, and the entry's
text is the arena's slice there. -/
theorem row_text_in_arena {index : Index} (valid : Valid index) {earlier later : List Row} {entry : Row}
    (split : index.table = earlier ++ entry :: later) :
    record index.bytes earlier.length = encodeRow (arena earlier).length entry ∧
      ((arena index.table).drop (arena earlier).length).take entry.text.length = entry.text ∧
      headerSize + rowSize * index.table.length + (arena earlier).length + entry.text.length ≤
        index.bytes.length := by
  obtain ⟨slice, inside⟩ := text_in_arena split
  refine ⟨by rw [valid.bytes]; exact record_of_encode split, slice, ?_⟩
  rw [valid.bytes]
  simp only [encode, List.length_append, length_magic, length_header, length_encodeRows, headerSize, rowSize,
    List.length_replicate]
  omega

end Terrane.Format.Index
