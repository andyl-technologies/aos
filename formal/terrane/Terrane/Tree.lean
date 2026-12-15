import Terrane.Base

/-!
# Trees

A tree is a `Node`. A directory node lists its entries as `(name, node)`
pairs. The list is the directory's one canonical form when every name is
valid and the names are strictly ascending by unsigned byte, at every depth
(`Canonical`). Every tree the system stores, hashes, compares, or sends is
canonical; a decoder rejects any other (`canonical` decides it).

What a directory *means* is a function from names to entries (`denote`).
Strict ascent leaves exactly one list for each such function
(`canonical_unique`). That is the fact the whole store rests on: two
directories with the same contents are the same value, so they encode to the
same bytes and get the same identifier, whatever sequence of edits produced
them. Comparing two subtrees is then one identifier comparison.

Names compare with Lean's `<` on `List UInt8`: lexicographic by unsigned
byte, a proper prefix first. An implementation compares names with `memcmp`
and breaks a tie by length.

Edits address an entry by path. `put` writes a node at a path and `remove`
deletes the entry at a path. Neither creates a parent: a `put` whose parent
is missing or is not a directory is refused, and so is a `put` under an
invalid name. A caller that wants `mkdir -p` issues one `put` of an empty
directory per missing level. `put` at the empty path replaces the root. An
edit rebuilds only the directories on the path; every sibling subtree is
shared with the old tree.

Theorems:

* `canonical_iff`: `canonical` decides `Canonical`.
* `canonical_unique`: two strictly ascending entry lists with the same
  denotation are equal.
* `find_insert`, `find_erase`: an insert or erase changes the denotation at
  its own name only.
* `put_canonical`, `remove_canonical`: edits keep a tree canonical.
* `lookup_put`, `lookup_put_other`: after a `put` the new node is at the
  path, everything beneath it is the new node's, and every path that is
  neither above nor below the edit reads as before.
* `lookup_remove`, `lookup_remove_other`: the same for `remove`.
* `put_missing_parent`: a `put` beneath a path that holds no directory is
  refused.
* `lookup_append`, `lookup_dir`, `lookup_one`: a lookup of a joined path is
  two lookups, and one step down is a search of the directory's entries.
* `canonical_lookup`, `canonical_empty`, `canonical_filter`: every node of a
  canonical tree, the empty directory, and a filtered directory are
  canonical.
* `insert_insert`, `find_filter`: writing an entry twice is writing it once,
  and a filter keeps exactly the entries it accepts.
-/

namespace Terrane.Tree

/-- The entries of one directory, as stored: `(name, node)` pairs. -/
abbrev Entries := List (Bytes × Node)

/-! ## Equality -/

mutual

/-- Structural equality of two nodes, as a computation. -/
def same : Node → Node → Bool
  | .file e s c, .file e' s' c' => decide (e = e' ∧ s = s' ∧ c = c')
  | .symlink t, .symlink t' => decide (t = t')
  | .dir es, .dir es' => sameEntries es es'
  | _, _ => false

/-- Structural equality of two entry lists, as a computation. -/
def sameEntries : Entries → Entries → Bool
  | [], [] => true
  | (n, x) :: rest, (n', x') :: rest' => decide (n = n') && same x x' && sameEntries rest rest'
  | _, _ => false

end

/-- Induction over nodes: to prove a property of every node, prove it for
files and symlinks, and for a directory given the property of each entry. -/
theorem Node.induct {P : Node → Prop} (file : ∀ e s c, P (.file e s c))
    (symlink : ∀ t, P (.symlink t))
    (dir : ∀ es : Entries, (∀ n x, (n, x) ∈ es → P x) → P (.dir es)) : ∀ x, P x := by
  intro x
  refine Node.rec (motive_1 := P) (motive_2 := fun es => ∀ n x, (n, x) ∈ es → P x)
    (motive_3 := fun p => P p.2) file symlink dir ?_ ?_ ?_ x
  · intro n x h
    cases h
  · intro head tail hHead hTail n x h
    cases h with
    | head => exact hHead
    | tail _ h => exact hTail n x h
  · intro n x h
    exact h

/-- `same` is equality. -/
theorem same_iff (a b : Node) : same a b = true ↔ a = b := by
  induction a using Node.induct generalizing b with
  | file e s c => cases b <;> simp [same]
  | symlink t => cases b <;> simp [same]
  | dir es ih =>
    cases b with
    | file => simp [same]
    | symlink => simp [same]
    | dir es' =>
      simp only [same, Node.dir.injEq]
      induction es generalizing es' with
      | nil => cases es' <;> simp [sameEntries]
      | cons head tail ihTail =>
        obtain ⟨n, x⟩ := head
        cases es' with
        | nil => simp [sameEntries]
        | cons head' tail' =>
          obtain ⟨n', x'⟩ := head'
          have hx := ih n x (List.mem_cons_self) x'
          have ht := ihTail (fun m y hm => ih m y (List.mem_cons_of_mem _ hm)) tail'
          simp [sameEntries, hx, ht, and_assoc]

/-- Equality of nodes is decidable. An implementation compares identifiers
instead: equal canonical nodes have equal encodings. -/
instance : DecidableEq Node := fun a b => decidable_of_iff _ (same_iff a b)

/-! ## One directory -/

/-- The entry under a name, if the directory has one. -/
def find (name : Bytes) : Entries → Option Node
  | [] => none
  | (n, x) :: rest => if n = name then some x else find name rest

/-- What a directory means: the function from each name to its entry. -/
def denote (es : Entries) : Bytes → Option Node := fun name => find name es

/-- The names are strictly ascending. In particular no name repeats. -/
def Sorted (es : Entries) : Prop := es.Pairwise fun a b => a.1 < b.1

/-- Strict ascent is decidable: compare each name with the next. -/
instance (es : Entries) : Decidable (Sorted es) := by
  unfold Sorted
  infer_instance

/-- Writes an entry: replaces the entry of that name, or adds one in order. -/
def insert (name : Bytes) (node : Node) : Entries → Entries
  | [] => [(name, node)]
  | (n, x) :: rest =>
    if name < n then (name, node) :: (n, x) :: rest
    else if name = n then (name, node) :: rest
    else (n, x) :: insert name node rest

/-- Deletes the entry of a name. -/
def erase (name : Bytes) (es : Entries) : Entries := es.filter fun e => e.1 ≠ name

/-- A found entry is in the list. -/
theorem mem_of_find {name : Bytes} {x : Node} {es : Entries} (found : find name es = some x) :
    (name, x) ∈ es := by
  induction es with
  | nil => cases found
  | cons head tail ih =>
    obtain ⟨n, y⟩ := head
    simp only [find] at found
    split at found
    · next eq =>
      cases found
      exact eq ▸ List.mem_cons_self
    · exact List.mem_cons_of_mem _ (ih found)

/-- A name that no entry carries is not found. -/
theorem find_eq_none {name : Bytes} {es : Entries} (absent : ∀ e ∈ es, e.1 ≠ name) :
    find name es = none := by
  induction es with
  | nil => rfl
  | cons head tail ih =>
    obtain ⟨n, y⟩ := head
    have ne : n ≠ name := absent (n, y) List.mem_cons_self
    simp only [find, ne, ↓reduceIte]
    exact ih fun e he => absent e (List.mem_cons_of_mem _ he)

/-- In a strictly ascending list, every listed entry is the one found. -/
theorem find_of_mem {name : Bytes} {x : Node} {es : Entries} (sorted : Sorted es)
    (mem : (name, x) ∈ es) : find name es = some x := by
  induction es with
  | nil => cases mem
  | cons head tail ih =>
    obtain ⟨n, y⟩ := head
    obtain ⟨below, sortedTail⟩ := List.pairwise_cons.mp sorted
    simp only [find]
    cases mem with
    | head => simp
    | tail _ inTail =>
      have lt : n < name := below _ inTail
      have ne : n ≠ name := fun eq => List.lt_irrefl name (eq ▸ lt)
      simp only [ne, ↓reduceIte]
      exact ih sortedTail inTail

/-- The canonical form is unique: two strictly ascending entry lists that
denote the same function are the same list. -/
theorem canonical_unique {es₁ es₂ : Entries} (sorted₁ : Sorted es₁) (sorted₂ : Sorted es₂)
    (same : denote es₁ = denote es₂) : es₁ = es₂ := by
  have agree : ∀ name, find name es₁ = find name es₂ := fun name => congrFun same name
  clear same
  induction es₁ generalizing es₂ with
  | nil =>
    cases es₂ with
    | nil => rfl
    | cons head _ =>
      have := agree head.1
      simp [find] at this
  | cons head₁ tail₁ ih =>
    obtain ⟨n, x⟩ := head₁
    cases es₂ with
    | nil =>
      have := agree n
      simp [find] at this
    | cons head₂ tail₂ =>
      obtain ⟨m, y⟩ := head₂
      obtain ⟨below₁, sortedTail₁⟩ := List.pairwise_cons.mp sorted₁
      obtain ⟨below₂, sortedTail₂⟩ := List.pairwise_cons.mp sorted₂
      have absent₁ : find n tail₁ = none :=
        find_eq_none fun e he eq => List.lt_irrefl n (eq ▸ below₁ e he)
      have absent₂ : find m tail₂ = none :=
        find_eq_none fun e he eq => List.lt_irrefl m (eq ▸ below₂ e he)
      have names : n = m := by
        apply Classical.byContradiction
        intro ne
        have atN := agree n
        have atM := agree m
        simp only [find, ne, Ne.symm ne, ↓reduceIte] at atN atM
        have lt₁ : m < n := below₂ _ (mem_of_find atN.symm)
        have lt₂ : n < m := below₁ _ (mem_of_find atM)
        exact List.lt_asymm lt₁ lt₂
      subst names
      have nodes : x = y := by
        have atN := agree n
        simpa [find] using atN
      subst nodes
      have tails : tail₁ = tail₂ := by
        apply ih sortedTail₁ sortedTail₂
        intro name
        have atName := agree name
        simp only [find] at atName
        by_cases eq : n = name
        · subst eq
          rw [absent₁, absent₂]
        · simpa [eq] using atName
      rw [tails]

/-- An insert changes the denotation at its own name and nowhere else. -/
theorem find_insert (name other : Bytes) (node : Node) (es : Entries) :
    find other (insert name node es) = if other = name then some node else find other es := by
  induction es with
  | nil =>
    by_cases eq : other = name
    · simp [insert, find, eq]
    · simp [insert, find, eq, Ne.symm eq]
  | cons head tail ih =>
    obtain ⟨n, x⟩ := head
    simp only [insert]
    split
    · by_cases eq : other = name
      · simp [find, eq]
      · simp [find, eq, Ne.symm eq]
    · split
      · next eq =>
        subst eq
        by_cases eq : other = name
        · simp [find, eq]
        · simp [find, eq, Ne.symm eq]
      · next ne =>
        by_cases eq : other = name
        · subst eq
          simp [find, ih, Ne.symm ne]
        · simp [find, ih, eq]

/-- How `erase` treats the first entry. -/
theorem erase_cons (name n : Bytes) (x : Node) (tail : Entries) :
    erase name ((n, x) :: tail) =
      if n = name then erase name tail else (n, x) :: erase name tail := by
  by_cases eq : n = name <;> simp [erase, eq]

/-- An erase empties the denotation at its own name and nowhere else. -/
theorem find_erase (name other : Bytes) (es : Entries) :
    find other (erase name es) = if other = name then none else find other es := by
  induction es with
  | nil => simp [erase, find]
  | cons head tail ih =>
    obtain ⟨n, x⟩ := head
    rw [erase_cons]
    by_cases eq : n = name
    · subst eq
      by_cases eq' : other = n
      · subst eq'
        simp [ih]
      · simp [ih, find, eq', Ne.symm eq']
    · by_cases eq' : other = name
      · subst eq'
        simp [eq, find, ih]
      · simp [eq, find, ih, eq']

/-- Every entry after an insert is the new one or was there before. -/
theorem mem_insert {name : Bytes} {node : Node} {es : Entries} {e : Bytes × Node}
    (mem : e ∈ insert name node es) : e = (name, node) ∨ e ∈ es := by
  induction es with
  | nil => simpa [insert] using mem
  | cons head tail ih =>
    obtain ⟨n, x⟩ := head
    simp only [insert] at mem
    split at mem
    · simpa using mem
    · split at mem
      · rcases List.mem_cons.mp mem with eq | inTail
        · exact .inl eq
        · exact .inr (List.mem_cons_of_mem _ inTail)
      · rcases List.mem_cons.mp mem with eq | inRest
        · exact .inr (eq ▸ List.mem_cons_self)
        · exact (ih inRest).imp id (List.mem_cons_of_mem _)

/-- An insert keeps the names strictly ascending. -/
theorem sorted_insert (name : Bytes) (node : Node) {es : Entries} (sorted : Sorted es) :
    Sorted (insert name node es) := by
  induction es with
  | nil => simp [insert, Sorted]
  | cons head tail ih =>
    obtain ⟨n, x⟩ := head
    obtain ⟨below, sortedTail⟩ := List.pairwise_cons.mp sorted
    simp only [insert]
    split
    · next lt =>
      refine List.pairwise_cons.mpr ⟨?_, sorted⟩
      intro e he
      rcases List.mem_cons.mp he with eq | inTail
      · exact eq ▸ lt
      · exact List.lt_trans lt (below e inTail)
    · split
      · next eq =>
        subst eq
        exact List.pairwise_cons.mpr ⟨below, sortedTail⟩
      · next notLt ne =>
        have lt : n < name := by
          rcases List.le_iff_lt_or_eq.mp (List.not_lt.mp notLt) with lt | eq
          · exact lt
          · exact absurd eq.symm ne
        refine List.pairwise_cons.mpr ⟨?_, ih sortedTail⟩
        intro e he
        rcases mem_insert he with eq | inTail
        · exact eq ▸ lt
        · exact below e inTail

/-- An erase keeps the names strictly ascending. -/
theorem sorted_erase (name : Bytes) {es : Entries} (sorted : Sorted es) :
    Sorted (erase name es) :=
  List.Pairwise.filter _ sorted

/-! ## Canonical trees -/

/-- A canonical tree: in every directory, at every depth, each name is valid
and the names are strictly ascending. Files and symlinks are always
canonical. -/
inductive Canonical : Node → Prop where
  /-- A file is canonical. -/
  | file (executable : Bool) (size : Nat) (content : ContentRef) :
    Canonical (.file executable size content)
  /-- A symlink is canonical. -/
  | symlink (target : Bytes) : Canonical (.symlink target)
  /-- A directory is canonical when its names ascend strictly and every entry
  has a valid name and a canonical node. -/
  | dir (es : Entries) (sorted : Sorted es) (names : ∀ n x, (n, x) ∈ es → validName n = true)
    (nodes : ∀ n x, (n, x) ∈ es → Canonical x) : Canonical (.dir es)

mutual

/-- Decides `Canonical`. A decoder runs this check, or one equivalent to it,
on every directory it accepts. -/
def canonical : Node → Bool
  | .dir es => decide (Sorted es) && canonicalEntries es
  | _ => true

/-- Every entry has a valid name and a canonical node. -/
def canonicalEntries : Entries → Bool
  | [] => true
  | (n, x) :: rest => validName n && canonical x && canonicalEntries rest

end

/-- `canonical` decides `Canonical`. -/
theorem canonical_iff (x : Node) : canonical x = true ↔ Canonical x := by
  induction x using Node.induct with
  | file e s c => simp [canonical, Canonical.file]
  | symlink t => simp [canonical, Canonical.symlink]
  | dir es ih =>
    have entries : canonicalEntries es = true ↔
        ∀ n x, (n, x) ∈ es → validName n = true ∧ Canonical x := by
      induction es with
      | nil => simp [canonicalEntries]
      | cons head tail ihTail =>
        obtain ⟨n, x⟩ := head
        have hx := ih n x List.mem_cons_self
        have ht := ihTail fun m y hm => ih m y (List.mem_cons_of_mem _ hm)
        simp only [canonicalEntries, Bool.and_eq_true, hx, ht]
        constructor
        · rintro ⟨⟨valid, canon⟩, rest⟩ m y hm
          rcases List.mem_cons.mp hm with eq | inTail
          · cases eq
            exact ⟨valid, canon⟩
          · exact rest m y inTail
        · intro all
          exact ⟨all n x List.mem_cons_self, fun m y hm => all m y (List.mem_cons_of_mem _ hm)⟩
    simp only [canonical, Bool.and_eq_true, decide_eq_true_eq, entries]
    constructor
    · rintro ⟨sorted, all⟩
      exact .dir es sorted (fun n x mem => (all n x mem).1) (fun n x mem => (all n x mem).2)
    · intro canon
      cases canon with
      | dir _ sorted names nodes => exact ⟨sorted, fun n x mem => ⟨names n x mem, nodes n x mem⟩⟩

/-- Canonical form is decidable, by `canonical`. -/
instance (x : Node) : Decidable (Canonical x) := decidable_of_iff _ (canonical_iff x)

/-- The entry list of a canonical directory ascends strictly. -/
theorem Canonical.sorted {es : Entries} (canon : Canonical (.dir es)) : Sorted es := by
  cases canon with
  | dir _ sorted _ _ => exact sorted

/-- Every entry of a canonical directory has a valid name and is canonical. -/
theorem Canonical.entry {es : Entries} (canon : Canonical (.dir es)) {n : Bytes} {x : Node}
    (mem : (n, x) ∈ es) : validName n = true ∧ Canonical x := by
  cases canon with
  | dir _ _ names nodes => exact ⟨names n x mem, nodes n x mem⟩

/-- An entry found in a canonical directory is canonical. -/
theorem Canonical.find {es : Entries} (canon : Canonical (.dir es)) {n : Bytes} {x : Node}
    (found : find n es = some x) : Canonical x :=
  (canon.entry (mem_of_find found)).2

/-- Writing a canonical node under a valid name keeps a directory canonical. -/
theorem canonical_insert {es : Entries} {name : Bytes} {node : Node}
    (canon : Canonical (.dir es)) (valid : validName name = true) (canonNode : Canonical node) :
    Canonical (.dir (insert name node es)) := by
  have all : ∀ n x, (n, x) ∈ insert name node es → validName n = true ∧ Canonical x := by
    intro n x mem
    rcases mem_insert mem with eq | old
    · cases eq
      exact ⟨valid, canonNode⟩
    · exact canon.entry old
  exact .dir _ (sorted_insert name node canon.sorted) (fun n x mem => (all n x mem).1)
    (fun n x mem => (all n x mem).2)

/-- Deleting an entry keeps a directory canonical. -/
theorem canonical_erase {es : Entries} (name : Bytes) (canon : Canonical (.dir es)) :
    Canonical (.dir (erase name es)) := by
  exact .dir _ (sorted_erase name canon.sorted)
    (fun n x mem => (canon.entry (List.mem_filter.mp mem).1).1)
    (fun n x mem => (canon.entry (List.mem_filter.mp mem).1).2)

/-! ## Paths -/

/-- The entry of a directory node under a name. A file or symlink has none. -/
def child (node : Node) (name : Bytes) : Option Node :=
  match node with
  | .dir es => find name es
  | _ => none

/-- The node at a path, walking down from `node`. The empty path is the node
itself. Symlinks are not followed: a symlink is a leaf. -/
def lookup : Node → Path → Option Node
  | node, [] => some node
  | node, name :: rest =>
    match child node name with
    | some next => lookup next rest
    | none => none

/-- Writes `new` at a path, replacing whatever is there. The empty path
replaces the root. Otherwise every name on the path must be valid, every
proper prefix of the path must already hold a directory, and the result
differs from `root` in the directories along the path only. `none` is a
refusal. -/
def put : Node → Path → Node → Option Node
  | _, [], new => some new
  | .dir es, name :: rest, new =>
    if validName name then
      match find name es with
      | some next => (put next rest new).map fun next' => .dir (insert name next' es)
      | none => if rest = [] then some (.dir (insert name new es)) else none
    else none
  | _, _ :: _, _ => none

/-- Deletes the entry at a path, with everything beneath it. The path must
name an existing entry; the root cannot be removed. `none` is a refusal. -/
def remove : Node → Path → Option Node
  | _, [] => none
  | .dir es, name :: rest =>
    match find name es with
    | some next =>
      if rest = [] then some (.dir (erase name es))
      else (remove next rest).map fun next' => .dir (insert name next' es)
    | none => none
  | _, _ :: _ => none

/-- A `put` of a canonical node into a canonical tree gives a canonical
tree. -/
theorem put_canonical {root new result : Node} {path : Path} (canonRoot : Canonical root)
    (canonNew : Canonical new) (done : put root path new = some result) : Canonical result := by
  induction path generalizing root result with
  | nil =>
    cases done
    exact canonNew
  | cons name rest ih =>
    cases root with
    | file => simp [put] at done
    | symlink => simp [put] at done
    | dir es =>
      simp only [put] at done
      split at done
      · next valid =>
        split at done
        · next next found =>
          cases stepped : put next rest new with
          | none => simp [stepped] at done
          | some next' =>
            simp only [stepped, Option.map_some, Option.some.injEq] at done
            subst done
            exact canonical_insert canonRoot valid (ih (canonRoot.find found) stepped)
        · split at done
          · cases done
            exact canonical_insert canonRoot valid canonNew
          · cases done
      · cases done

/-- A `remove` from a canonical tree gives a canonical tree. -/
theorem remove_canonical {root result : Node} {path : Path} (canonRoot : Canonical root)
    (done : remove root path = some result) : Canonical result := by
  induction path generalizing root result with
  | nil => cases done
  | cons name rest ih =>
    cases root with
    | file => simp [remove] at done
    | symlink => simp [remove] at done
    | dir es =>
      simp only [remove] at done
      split at done
      · next next found =>
        split at done
        · cases done
          exact canonical_erase name canonRoot
        · cases stepped : remove next rest with
          | none => simp [stepped] at done
          | some next' =>
            simp only [stepped, Option.map_some, Option.some.injEq] at done
            subst done
            exact canonical_insert canonRoot (canonRoot.entry (mem_of_find found)).1
              (ih (canonRoot.find found) stepped)
      · cases done

/-- After a `put`, the path holds the new node, and every path beneath it
reads from the new node. -/
theorem lookup_put {root new result : Node} {path : Path} (below : Path)
    (done : put root path new = some result) :
    lookup result (path ++ below) = lookup new below := by
  induction path generalizing root result with
  | nil =>
    cases done
    rfl
  | cons name rest ih =>
    cases root with
    | file => simp [put] at done
    | symlink => simp [put] at done
    | dir es =>
      simp only [put] at done
      split at done
      · split at done
        · next next found =>
          cases stepped : put next rest new with
          | none => simp [stepped] at done
          | some next' =>
            simp only [stepped, Option.map_some, Option.some.injEq] at done
            subst done
            simp [lookup, child, find_insert, ih stepped]
        · split at done
          · next isLast =>
            cases done
            subst isLast
            simp [lookup, child, find_insert]
          · cases done
      · cases done

/-- A `put` leaves every path that is neither above nor below the edited
path reading exactly as before. -/
theorem lookup_put_other {root new result : Node} {path other : Path}
    (done : put root path new = some result) (notBelow : ¬ path <+: other)
    (notAbove : ¬ other <+: path) : lookup result other = lookup root other := by
  induction path generalizing root result other with
  | nil => exact absurd List.nil_prefix notBelow
  | cons name rest ih =>
    cases other with
    | nil => exact absurd List.nil_prefix notAbove
    | cons name' rest' =>
      cases root with
      | file => simp [put] at done
      | symlink => simp [put] at done
      | dir es =>
        simp only [put] at done
        split at done
        · by_cases eq : name' = name
          · subst eq
            have notBelow' : ¬ rest <+: rest' := fun h =>
              notBelow (List.cons_prefix_cons.mpr ⟨rfl, h⟩)
            have notAbove' : ¬ rest' <+: rest := fun h =>
              notAbove (List.cons_prefix_cons.mpr ⟨rfl, h⟩)
            split at done
            · next next found =>
              cases stepped : put next rest new with
              | none => simp [stepped] at done
              | some next' =>
                simp only [stepped, Option.map_some, Option.some.injEq] at done
                subst done
                simp [lookup, child, find_insert, found, ih stepped notBelow' notAbove']
            · split at done
              · next isLast => exact absurd (isLast ▸ List.nil_prefix) notBelow'
              · cases done
          · have unchanged : ∀ node : Node,
                lookup (.dir (insert name node es)) (name' :: rest') =
                  lookup (.dir es) (name' :: rest') := by
              intro node
              simp [lookup, child, find_insert, eq]
            split at done
            · next next found =>
              cases stepped : put next rest new with
              | none => simp [stepped] at done
              | some next' =>
                simp only [stepped, Option.map_some, Option.some.injEq] at done
                subst done
                exact unchanged _
            · split at done
              · cases done
                exact unchanged _
              · cases done
        · cases done

/-- After a `remove`, nothing is at the path or beneath it. -/
theorem lookup_remove {root result : Node} {path : Path} (below : Path)
    (done : remove root path = some result) : lookup result (path ++ below) = none := by
  induction path generalizing root result with
  | nil => cases done
  | cons name rest ih =>
    cases root with
    | file => simp [remove] at done
    | symlink => simp [remove] at done
    | dir es =>
      simp only [remove] at done
      split at done
      · next next found =>
        split at done
        · next isLast =>
          cases done
          subst isLast
          simp [lookup, child, find_erase]
        · cases stepped : remove next rest with
          | none => simp [stepped] at done
          | some next' =>
            simp only [stepped, Option.map_some, Option.some.injEq] at done
            subst done
            simp [lookup, child, find_insert, ih stepped]
      · cases done

/-- A `remove` leaves every path that is neither above nor below the removed
path reading exactly as before. -/
theorem lookup_remove_other {root result : Node} {path other : Path}
    (done : remove root path = some result) (notBelow : ¬ path <+: other)
    (notAbove : ¬ other <+: path) : lookup result other = lookup root other := by
  induction path generalizing root result other with
  | nil => cases done
  | cons name rest ih =>
    cases other with
    | nil => exact absurd List.nil_prefix notAbove
    | cons name' rest' =>
      cases root with
      | file => simp [remove] at done
      | symlink => simp [remove] at done
      | dir es =>
        simp only [remove] at done
        split at done
        · next next found =>
          by_cases eq : name' = name
          · subst eq
            have notBelow' : ¬ rest <+: rest' := fun h =>
              notBelow (List.cons_prefix_cons.mpr ⟨rfl, h⟩)
            have notAbove' : ¬ rest' <+: rest := fun h =>
              notAbove (List.cons_prefix_cons.mpr ⟨rfl, h⟩)
            split at done
            · next isLast => exact absurd (isLast ▸ List.nil_prefix) notBelow'
            · cases stepped : remove next rest with
              | none => simp [stepped] at done
              | some next' =>
                simp only [stepped, Option.map_some, Option.some.injEq] at done
                subst done
                simp [lookup, child, find_insert, found, ih stepped notBelow' notAbove']
          · split at done
            · cases done
              simp [lookup, child, find_erase, eq]
            · cases stepped : remove next rest with
              | none => simp [stepped] at done
              | some next' =>
                simp only [stepped, Option.map_some, Option.some.injEq] at done
                subst done
                simp [lookup, child, find_insert, eq]
        · cases done

/-- No implicit parents: a `put` beneath a path that does not hold a
directory is refused. -/
theorem put_missing_parent {root : Node} {parent : Path} (name : Bytes) (rest : Path)
    (new : Node) (noDir : ∀ es, lookup root parent ≠ some (.dir es)) :
    put root (parent ++ name :: rest) new = none := by
  induction parent generalizing root with
  | nil =>
    cases root with
    | file => simp [put]
    | symlink => simp [put]
    | dir es => exact absurd rfl (noDir es)
  | cons head tail ih =>
    cases root with
    | file => simp [put]
    | symlink => simp [put]
    | dir es =>
      simp only [List.cons_append, put]
      split
      · split
        · next next found =>
          have noDir' : ∀ es', lookup next tail ≠ some (.dir es') := by
            intro es' eq
            exact noDir es' (by simp [lookup, child, found, eq])
          simp [ih noDir']
        · simp
      · rfl

/-! ## Lemmas for layouts built on trees

Facts that modules laying files out at fixed paths need: lookups compose,
every node of a canonical tree is canonical, and filtering or rewriting a
directory's entries behaves as the denotation says. -/

/-- Walking a joined path is walking its first part and then its second. -/
theorem lookup_append (tree : Node) (first second : Path) :
    Tree.lookup tree (first ++ second) = (Tree.lookup tree first).bind (Tree.lookup · second) := by
  induction first generalizing tree with
  | nil => rfl
  | cons name rest ih =>
    simp only [List.cons_append, Tree.lookup]
    cases Tree.child tree name with
    | none => rfl
    | some next => exact ih next

/-- One step down from a directory is a search of its entries. -/
theorem lookup_dir (entries : Entries) (name : Bytes) (rest : Path) :
    Tree.lookup (.dir entries) (name :: rest) =
      (Tree.find name entries).bind (Tree.lookup · rest) := by
  simp only [Tree.lookup, Tree.child]
  cases Tree.find name entries <;> rfl

/-- One step down from a directory, and no further, is a search of its
entries. -/
theorem lookup_one (entries : Entries) (name : Bytes) :
    Tree.lookup (.dir entries) [name] = Tree.find name entries := by
  rw [lookup_dir]
  cases Tree.find name entries <;> rfl

/-- Every node of a canonical tree is canonical. -/
theorem canonical_lookup {tree node : Node} (canon : Canonical tree) :
    ∀ {path : Path}, Tree.lookup tree path = some node → Canonical node := by
  intro path
  induction path generalizing tree with
  | nil =>
    intro found
    cases found
    exact canon
  | cons name rest ih =>
    intro found
    cases tree with
    | dir entries =>
      rw [lookup_dir] at found
      cases step : Tree.find name entries with
      | none => simp [step] at found
      | some next =>
        rw [step] at found
        exact ih (canon.find step) found
    | file executable size content => simp [Tree.lookup, Tree.child] at found
    | symlink target => simp [Tree.lookup, Tree.child] at found

/-- The empty directory is canonical. -/
theorem canonical_empty : Canonical (.dir []) :=
  .dir [] List.Pairwise.nil (fun _ _ mem => nomatch mem) (fun _ _ mem => nomatch mem)

/-- Writing an entry twice is writing it once. -/
theorem insert_insert (name : Bytes) (first second : Node) (entries : Entries) :
    Tree.insert name second (Tree.insert name first entries) = Tree.insert name second entries := by
  induction entries with
  | nil => simp [Tree.insert, List.lt_irrefl]
  | cons head rest ih =>
    obtain ⟨key, old⟩ := head
    by_cases less : name < key
    · simp [Tree.insert, less, List.lt_irrefl]
    · by_cases same : name = key
      · simp [Tree.insert, same, List.lt_irrefl]
      · simp [Tree.insert, less, same, ih]

/-- Filtering a directory's entries keeps the entry of a name exactly when
the filter keeps it. -/
theorem find_filter {entries : Entries} (sorted : Sorted entries) (keep : Bytes × Node → Bool)
    (name : Bytes) :
    Tree.find name (entries.filter keep) =
      (Tree.find name entries).filter fun node => keep (name, node) := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
    obtain ⟨key, node⟩ := head
    obtain ⟨below, sortedRest⟩ := List.pairwise_cons.mp sorted
    have later : key = name → Tree.find name rest = none := fun same =>
      Tree.find_eq_none fun e mem eq => List.lt_irrefl key (by
        have lt := below e mem
        rw [eq, ← same] at lt
        exact lt)
    by_cases kept : keep (key, node) = true
    · by_cases same : key = name
      · subst same
        simp [kept, Tree.find, Option.filter]
      · simp [kept, Tree.find, same, ih sortedRest]
    · by_cases same : key = name
      · subst same
        simp [kept, Tree.find, Option.filter, ih sortedRest, later rfl]
      · simp [kept, Tree.find, same, ih sortedRest]

/-- Filtering a canonical directory's entries leaves a canonical directory. -/
theorem canonical_filter {entries : Entries} (canon : Canonical (.dir entries))
    (keep : Bytes × Node → Bool) : Canonical (.dir (entries.filter keep)) :=
  .dir _ (List.Pairwise.filter _ canon.sorted)
    (fun _ _ mem => (canon.entry (List.mem_filter.mp mem).1).1)
    (fun _ _ mem => (canon.entry (List.mem_filter.mp mem).1).2)

/-! ## File-size and content-reference consistency -/

/-- Every file node in the tree reports the actual byte length of its
referenced content (`contentSize content = some size`), recursively through
every directory. Kept separate from `Canonical` so structural tree operations
remain store-independent. -/
inductive SizeConsistent (contentSize : ContentRef → Option Nat) : Node → Prop where
  /-- A regular file's declared `size` equals its backing content size. -/
  | file (executable : Bool) (size : Nat) (content : ContentRef)
      (ok : contentSize content = some size) :
    SizeConsistent contentSize (.file executable size content)
  /-- A symbolic link has no file content reference. -/
  | symlink (target : Bytes) : SizeConsistent contentSize (.symlink target)
  /-- A directory is size-consistent when every entry is. -/
  | dir (es : Entries) (nodes : ∀ n x, (n, x) ∈ es → SizeConsistent contentSize x) :
    SizeConsistent contentSize (.dir es)

/-- Every file node in the tree matches its `ContentRef` form against the
chunker threshold `minChunk`: `.inline` iff `size ≤ minChunk`, and `.chunked`
iff `minChunk < size`, recursively through every directory. -/
inductive RefKindConsistent (minChunk : Nat) : Node → Prop where
  /-- An inline single-chunk file has `size ≤ minChunk`. -/
  | fileInline (executable : Bool) (size : Nat) (chunk : Digest) (le : size ≤ minChunk) :
    RefKindConsistent minChunk (.file executable size (.inline chunk))
  /-- A chunked multi-chunk manifest file has `minChunk < size`. -/
  | fileChunked (executable : Bool) (size : Nat) (manifest : Digest) (gt : minChunk < size) :
    RefKindConsistent minChunk (.file executable size (.chunked manifest))
  /-- A symbolic link has no content reference. -/
  | symlink (target : Bytes) : RefKindConsistent minChunk (.symlink target)
  /-- A directory is reference-kind-consistent when every entry is. -/
  | dir (es : Entries) (nodes : ∀ n x, (n, x) ∈ es → RefKindConsistent minChunk x) :
    RefKindConsistent minChunk (.dir es)

/-- The empty directory is size-consistent for any content-size oracle. -/
theorem SizeConsistent.empty {contentSize : ContentRef → Option Nat} :
    SizeConsistent contentSize (.dir []) :=
  .dir [] fun _ _ mem => nomatch mem

/-- Every entry of a size-consistent directory is size-consistent. -/
theorem SizeConsistent.entry {contentSize : ContentRef → Option Nat} {es : Entries}
    (ok : SizeConsistent contentSize (.dir es)) {n : Bytes} {x : Node} (mem : (n, x) ∈ es) :
    SizeConsistent contentSize x := by
  cases ok with
  | dir _ nodes => exact nodes n x mem

/-- An entry found in a size-consistent directory is size-consistent. -/
theorem SizeConsistent.find {contentSize : ContentRef → Option Nat} {es : Entries}
    (ok : SizeConsistent contentSize (.dir es)) {n : Bytes} {x : Node}
    (found : Tree.find n es = some x) : SizeConsistent contentSize x :=
  ok.entry (mem_of_find found)

/-- Inserting a size-consistent node keeps a directory size-consistent. -/
theorem SizeConsistent.insert {contentSize : ContentRef → Option Nat} {es : Entries} {name : Bytes}
    {node : Node} (ok : SizeConsistent contentSize (.dir es))
    (okNode : SizeConsistent contentSize node) :
    SizeConsistent contentSize (.dir (Tree.insert name node es)) := by
  refine .dir _ fun n x mem => ?_
  rcases mem_insert mem with eq | old
  · cases eq; exact okNode
  · exact ok.entry old

/-- Erasing an entry keeps a directory size-consistent. -/
theorem SizeConsistent.erase {contentSize : ContentRef → Option Nat} {es : Entries} (name : Bytes)
    (ok : SizeConsistent contentSize (.dir es)) :
    SizeConsistent contentSize (.dir (Tree.erase name es)) :=
  .dir _ fun _ _ mem => ok.entry (List.mem_filter.mp mem).1

/-- Every node reached by `Tree.lookup` in a size-consistent tree is
size-consistent. -/
theorem SizeConsistent.lookup {contentSize : ContentRef → Option Nat} {tree node : Node}
    (ok : SizeConsistent contentSize tree) :
    ∀ {path : Path}, Tree.lookup tree path = some node → SizeConsistent contentSize node := by
  intro path
  induction path generalizing tree with
  | nil =>
    intro found
    cases found
    exact ok
  | cons name rest ih =>
    intro found
    cases tree with
    | dir entries =>
      rw [lookup_dir] at found
      cases step : Tree.find name entries with
      | none => simp [step] at found
      | some next =>
        rw [step] at found
        exact ih (ok.find step) found
    | file _ _ _ => simp [Tree.lookup, Tree.child] at found
    | symlink _ => simp [Tree.lookup, Tree.child] at found

/-- Putting a size-consistent node into a size-consistent tree produces a
size-consistent tree. -/
theorem SizeConsistent.put {contentSize : ContentRef → Option Nat} {root new result : Node}
    {path : Path} (okRoot : SizeConsistent contentSize root)
    (okNew : SizeConsistent contentSize new) (done : Tree.put root path new = some result) :
    SizeConsistent contentSize result := by
  induction path generalizing root result with
  | nil =>
    cases done
    exact okNew
  | cons name rest ih =>
    cases root with
    | file => simp [Tree.put] at done
    | symlink => simp [Tree.put] at done
    | dir es =>
      simp only [Tree.put] at done
      split at done
      · split at done
        · next next found =>
          cases stepped : Tree.put next rest new with
          | none => simp [stepped] at done
          | some next' =>
            simp only [stepped, Option.map_some, Option.some.injEq] at done
            subst done
            exact okRoot.insert (ih (okRoot.find found) stepped)
        · split at done
          · cases done
            exact okRoot.insert okNew
          · cases done
      · cases done

/-- Removing an entry from a size-consistent tree produces a size-consistent
tree. -/
theorem SizeConsistent.remove {contentSize : ContentRef → Option Nat} {root result : Node}
    {path : Path} (okRoot : SizeConsistent contentSize root)
    (done : Tree.remove root path = some result) :
    SizeConsistent contentSize result := by
  induction path generalizing root result with
  | nil => cases done
  | cons name rest ih =>
    cases root with
    | file => simp [Tree.remove] at done
    | symlink => simp [Tree.remove] at done
    | dir es =>
      simp only [Tree.remove] at done
      split at done
      · next next found =>
        split at done
        · cases done
          exact okRoot.erase name
        · cases stepped : Tree.remove next rest with
          | none => simp [stepped] at done
          | some next' =>
            simp only [stepped, Option.map_some, Option.some.injEq] at done
            subst done
            exact okRoot.insert (ih (okRoot.find found) stepped)
      · cases done

/-- In a size-consistent file node with `size = 0`, any bytes read from its
content reference are empty (`[]`). -/
theorem SizeConsistent.empty_bytes {read : ContentRef → Option Bytes} {executable : Bool}
    {content : ContentRef} {bytes : Bytes}
    (ok : SizeConsistent (fun ref => (read ref).map List.length) (.file executable 0 content))
    (hRead : read content = some bytes) : bytes = [] := by
  cases ok with
  | file _ _ _ hSize =>
    rw [hRead] at hSize
    simp only [Option.map_some, Option.some.injEq] at hSize
    exact List.eq_nil_of_length_eq_zero hSize

/-- Partial / resident size consistency: for every regular file, whenever its
content reference is currently present in `contentSize`, the actual byte length
agrees with the declared `size` (so a corrupt `size = 0` file backed by
non-empty resident content is rejected, while lazily unfetched files with
`contentSize content = none` remain permitted). -/
inductive ResidentSizeConsistent (contentSize : ContentRef → Option Nat) : Node → Prop where
  | file (executable : Bool) (size : Nat) (content : ContentRef)
      (ok : ∀ actual, contentSize content = some actual → actual = size) :
      ResidentSizeConsistent contentSize (.file executable size content)
  | symlink (target : Bytes) : ResidentSizeConsistent contentSize (.symlink target)
  | dir (es : Entries) (nodes : ∀ n x, (n, x) ∈ es → ResidentSizeConsistent contentSize x) :
      ResidentSizeConsistent contentSize (.dir es)

/-- Total `SizeConsistent` implies `ResidentSizeConsistent`. -/
theorem ResidentSizeConsistent.of_sizeConsistent {contentSize : ContentRef → Option Nat}
    {node : Node} (ok : SizeConsistent contentSize node) :
    ResidentSizeConsistent contentSize node := by
  induction ok with
  | file executable size content hSize =>
    exact .file executable size content fun actual hAct => by
      rw [hSize] at hAct
      exact (Option.some.inj hAct).symm
  | symlink target => exact .symlink target
  | dir es _ ih => exact .dir es ih

/-- Looking up any path in a `ResidentSizeConsistent` tree yields a
`ResidentSizeConsistent` node. -/
theorem ResidentSizeConsistent.lookup {contentSize : ContentRef → Option Nat} {root node : Node}
    {path : Path} (ok : ResidentSizeConsistent contentSize root)
    (found : Tree.lookup root path = some node) :
    ResidentSizeConsistent contentSize node := by
  induction path generalizing root with
  | nil =>
    cases found
    exact ok
  | cons name rest ih =>
    cases root with
    | file => simp [Tree.lookup, Tree.child] at found
    | symlink => simp [Tree.lookup, Tree.child] at found
    | dir es =>
      cases ok with
      | dir _ nodes =>
        simp only [Tree.lookup, Tree.child] at found
        cases hFind : find name es with
        | none => simp [hFind] at found
        | some child =>
          rw [hFind] at found
          exact ih (nodes name child (mem_of_find hFind)) found

end Terrane.Tree
