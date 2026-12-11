import Terrane.Tree

/-!
# Diff, apply, and three-way merge

Version control over trees needs three operations: `diff` (what changed
between two trees), `apply` (replay those changes), and `merge` (combine two
trees that grew from a common base). All three are pure functions of
canonical trees. None reads history, a clock, or the store.

All three work one directory at a time over a *slot*: the entry a directory
has under one name, or `none` when it has no such entry. For a pair (diff) or
a triple (merge) of slots the rule is decided by equality alone, and only
when the slots on both sides hold directories does the operation descend,
visiting the union of the two directories' names in ascending order. Equal
slots are never entered. An implementation compares identifiers, so an
unchanged subtree of any size costs one comparison and the work is
proportional to what changed.

`diff old new` lists changes in ascending path order. A change is `added`,
`removed`, or `changed`; the last replaces an entry where at least one side
is not a directory. `apply` replays a change list with `Tree.put` and
`Tree.remove`.

`merge policy base ours theirs` applies, per slot, the first rule that fits:

1. ours = theirs: take it.
2. ours = base: take theirs (only theirs changed it).
3. theirs = base: take ours (only ours changed it).
4. ours and theirs are both directories: merge them name by name. The base
   slot's entries are the base for the names; a base that is absent or not a
   directory counts as an empty directory.
5. otherwise the slot is a conflict.

A conflict is resolved by the policy: `ours` and `theirs` take that side
whole, and `fail` refuses the merge and returns every conflicting path in
ascending order. No conflict marker is ever stored in a tree. A slot may be
absent on any side, so a deletion merges like any other change: deleted on
one side and untouched on the other is a deletion; deleted on one side and
modified on the other is a conflict.

Theorems:

* `diff_self`, `apply_diff`: a tree differs from itself by nothing, and
  applying `diff a b` to `a` gives `b`.
* `merge_unchanged_ours`, `merge_unchanged_theirs`, `merge_same`: the three
  identities `merge b b t = t`, `merge b o b = o`, `merge b x x = x`.
* `merge_canonical`: merging canonical trees gives a canonical tree.
* `merge_total`: with policy `ours` or `theirs` a merge never fails.
* `mem_conflictsAt`, `merge_fail_iff`, `merge_fail_paths`: policy `fail`
  refuses exactly when some path is a `Conflict`, and returns exactly those
  paths.
* `mergeAt_side`, `merge_clean`: without conflicts the policy does not
  affect the result.
* `mergeAt_slot`: the merged directory holds, under each name, the merge of
  the three slots of that name.
* `merge_takes_theirs`, `merge_takes_ours`: in a merge without conflicts,
  every path one side left as in the base reads as on the other side. So
  when the two sides changed different paths, the result has both sets of
  changes.
* `merge_comm`: three-way merge with policy `fail` is commutative
  (`merge .fail b o t = merge .fail b t o`), producing the exact same tree
  or exact same conflict path list regardless of branch order.
* `merge_sizeConsistent`: merging `SizeConsistent` trees produces a
  `SizeConsistent` tree.
-/

namespace Terrane.Algebra

open Tree

/-! ## Names and slots -/

/-- The ascending union of two ascending name lists. -/
def names : List Bytes → List Bytes → List Bytes
  | [], ys => ys
  | x :: xs, [] => x :: xs
  | x :: xs, y :: ys =>
    if x < y then x :: names xs (y :: ys)
    else if y < x then y :: names (x :: xs) ys
    else x :: names xs ys
termination_by xs ys => xs.length + ys.length
decreasing_by all_goals simp; all_goals omega

/-- A name is in the union exactly when it is in one of the lists. -/
theorem mem_names {n : Bytes} {xs ys : List Bytes} : n ∈ names xs ys ↔ n ∈ xs ∨ n ∈ ys := by
  fun_induction names xs ys with
  | case1 => simp
  | case2 => simp
  | case3 x xs y ys lt ih => simp [ih, or_assoc]
  | case4 x xs y ys notLt lt ih => simp only [List.mem_cons, ih]; grind
  | case5 x xs y ys notLt notGt ih =>
    have eq : x = y := List.le_antisymm (List.not_lt.mp notGt) (List.not_lt.mp notLt)
    simp only [List.mem_cons, ih, eq]
    grind

/-- The union of two strictly ascending lists is strictly ascending. -/
theorem names_sorted {xs ys : List Bytes} (sx : xs.Pairwise (· < ·)) (sy : ys.Pairwise (· < ·)) :
    (names xs ys).Pairwise (· < ·) := by
  fun_induction names xs ys with
  | case1 => exact sy
  | case2 => exact sx
  | case3 x xs y ys lt ih =>
    obtain ⟨belowX, sx'⟩ := List.pairwise_cons.mp sx
    obtain ⟨belowY, _⟩ := List.pairwise_cons.mp sy
    refine List.pairwise_cons.mpr ⟨fun z hz => ?_, ih sx' sy⟩
    rcases mem_names.mp hz with inX | inY
    · exact belowX z inX
    · rcases List.mem_cons.mp inY with eq | inY'
      · exact eq ▸ lt
      · exact List.lt_trans lt (belowY z inY')
  | case4 x xs y ys notLt lt ih =>
    obtain ⟨belowX, _⟩ := List.pairwise_cons.mp sx
    obtain ⟨belowY, sy'⟩ := List.pairwise_cons.mp sy
    refine List.pairwise_cons.mpr ⟨fun z hz => ?_, ih sx sy'⟩
    rcases mem_names.mp hz with inX | inY
    · rcases List.mem_cons.mp inX with eq | inX'
      · exact eq ▸ lt
      · exact List.lt_trans lt (belowX z inX')
    · exact belowY z inY
  | case5 x xs y ys notLt notGt ih =>
    have eq : x = y := List.le_antisymm (List.not_lt.mp notGt) (List.not_lt.mp notLt)
    obtain ⟨belowX, sx'⟩ := List.pairwise_cons.mp sx
    obtain ⟨belowY, sy'⟩ := List.pairwise_cons.mp sy
    refine List.pairwise_cons.mpr ⟨fun z hz => ?_, ih sx' sy'⟩
    rcases mem_names.mp hz with inX | inY
    · exact belowX z inX
    · exact eq ▸ belowY z inY

/-- The names two directories have between them, ascending. -/
def union (a b : Entries) : List Bytes := names (a.map (·.1)) (b.map (·.1))

/-- A name is listed exactly when the directory has an entry for it. -/
theorem mem_keys {n : Bytes} {es : Entries} : n ∈ es.map (·.1) ↔ find n es ≠ none := by
  induction es with
  | nil => simp [find]
  | cons head tail ih =>
    obtain ⟨m, x⟩ := head
    by_cases eq : m = n
    · simp [find, eq]
    · simp [find, eq, ih, Ne.symm eq]

/-- A name is in the union exactly when one of the directories has it. -/
theorem mem_union {n : Bytes} {a b : Entries} :
    n ∈ union a b ↔ find n a ≠ none ∨ find n b ≠ none := by
  simp only [union, mem_names, mem_keys]

/-- The union of two canonical directories' names is strictly ascending. -/
theorem union_sorted {a b : Entries} (sa : Sorted a) (sb : Sorted b) :
    (union a b).Pairwise (· < ·) :=
  names_sorted (List.pairwise_map.mpr sa) (List.pairwise_map.mpr sb)

/-- Every name in the union of two canonical directories is valid. -/
theorem union_valid {n : Bytes} {a b : Entries} (ca : Canonical (.dir a)) (cb : Canonical (.dir b))
    (mem : n ∈ union a b) : validName n = true := by
  rcases mem_union.mp mem with inA | inB
  · cases found : find n a with
    | none => exact absurd found inA
    | some x => exact (ca.entry (mem_of_find found)).1
  · cases found : find n b with
    | none => exact absurd found inB
    | some x => exact (cb.entry (mem_of_find found)).1

/-- The entries of a slot: those of a directory, and none for a slot that is
empty or holds a file or symlink. -/
def entries : Option Node → Entries
  | some (.dir es) => es
  | _ => []

/-- The slot under a name inside a slot. -/
def slot (parent : Option Node) (name : Bytes) : Option Node := find name (entries parent)

/-- The slot at a path below a slot. `Tree.lookup` on a present node. -/
def walk : Option Node → Path → Option Node
  | start, [] => start
  | start, name :: rest => walk (slot start name) rest

/-- Nothing is below an empty slot. -/
theorem walk_none (path : Path) : walk none path = none := by
  induction path with
  | nil => rfl
  | cons name rest ih => simpa [walk, slot, entries, find] using ih

/-- `walk` from a present node is `Tree.lookup`. -/
theorem walk_some (node : Node) (path : Path) : walk (some node) path = lookup node path := by
  induction path generalizing node with
  | nil => rfl
  | cons name rest ih =>
    have same : slot (some node) name = child node name := by
      cases node <;> simp [slot, entries, child, find]
    simp only [walk, lookup, same]
    cases child node name with
    | none => exact walk_none rest
    | some next => exact ih next

/-- A slot is canonical when the node it holds, if any, is. -/
def CanonicalSlot (s : Option Node) : Prop := ∀ x, s = some x → Canonical x

/-- The slots of a canonical slot are canonical. -/
theorem canonical_slot {parent : Option Node} (canon : CanonicalSlot parent) (name : Bytes) :
    CanonicalSlot (slot parent name) := by
  intro x found
  cases parent with
  | none => simp [slot, entries, find] at found
  | some node =>
    cases node with
    | dir es => exact (canon _ rfl).find found
    | file => simp [slot, entries, find] at found
    | symlink => simp [slot, entries, find] at found

/-- A found entry is smaller than its directory; recursion per slot ends. -/
theorem sizeOf_find (name : Bytes) (es : Entries) : sizeOf (find name es) ≤ 1 + sizeOf es := by
  induction es with
  | nil => simp [find]
  | cons head tail ih =>
    obtain ⟨n, x⟩ := head
    simp only [find]
    split
    · simp
      omega
    · simp
      omega

/-- Induction over slots: prove a property for every slot that is not a
directory, and for a directory given the property of each of its slots. -/
theorem slot_induct {P : Option Node → Prop} (leaf : ∀ s, (∀ es, s ≠ some (.dir es)) → P s)
    (dir : ∀ es, (∀ n, P (find n es)) → P (some (.dir es))) : ∀ s, P s := by
  intro s
  cases s with
  | none => exact leaf none fun _ h => by cases h
  | some x =>
    induction x using Node.induct with
    | file e s c => exact leaf _ fun _ h => by cases h
    | symlink t => exact leaf _ fun _ h => by cases h
    | dir es ih =>
      refine dir es fun n => ?_
      cases found : find n es with
      | none => exact leaf none fun _ h => by cases h
      | some x => exact ih n x (mem_of_find found)

/-- Builds a directory from a per-name result: one entry per name that has
one, in the order of the names. -/
def keyed (ns : List Bytes) (f : Bytes → Option Node) : Entries :=
  ns.filterMap fun name => (f name).map fun node => (name, node)

/-- `keyed` depends on the results for the listed names only. -/
theorem keyed_congr {ns : List Bytes} {f g : Bytes → Option Node} (same : ∀ n ∈ ns, f n = g n) :
    keyed ns f = keyed ns g := by
  induction ns with
  | nil => rfl
  | cons n rest ih =>
    have ih' := ih fun m hm => same m (List.mem_cons_of_mem _ hm)
    simp only [keyed, List.filterMap_cons, same n List.mem_cons_self] at ih' ⊢
    rw [ih']

/-- Each entry of `keyed` is the result for a listed name. -/
theorem mem_keyed {ns : List Bytes} {f : Bytes → Option Node} {n : Bytes} {x : Node}
    (mem : (n, x) ∈ keyed ns f) : n ∈ ns ∧ f n = some x := by
  simp only [keyed, List.mem_filterMap, Option.map_eq_some_iff, Prod.mk.injEq] at mem
  obtain ⟨m, inNs, y, fm, rfl, rfl⟩ := mem
  exact ⟨inNs, fm⟩

/-- Ascending names give an ascending directory. -/
theorem keyed_sorted {ns : List Bytes} (f : Bytes → Option Node) (sorted : ns.Pairwise (· < ·)) :
    Sorted (keyed ns f) := by
  refine List.pairwise_filterMap.mpr (sorted.imp ?_)
  intro a a' lt b hb b' hb'
  simp only [Option.map_eq_some_iff] at hb hb'
  obtain ⟨_, _, rfl⟩ := hb
  obtain ⟨_, _, rfl⟩ := hb'
  exact lt

/-- The slot of `keyed` under a listed name is that name's result. -/
theorem find_keyed {ns : List Bytes} (f : Bytes → Option Node) (sorted : ns.Pairwise (· < ·))
    (k : Bytes) : find k (keyed ns f) = if k ∈ ns then f k else none := by
  induction ns with
  | nil => simp [keyed, find]
  | cons n rest ih =>
    obtain ⟨below, sortedRest⟩ := List.pairwise_cons.mp sorted
    have ih' := ih sortedRest
    have notIn : n ∉ rest := fun h => List.lt_irrefl n (below n h)
    simp only [keyed, List.filterMap_cons] at ih' ⊢
    cases fn : f n with
    | none =>
      simp only [Option.map_none, ih']
      by_cases eq : k = n
      · subst eq
        simp [notIn, fn]
      · simp [eq]
    | some v =>
      simp only [Option.map_some, find, ih']
      by_cases eq : n = k
      · subst eq
        simp [fn]
      · simp [eq, Ne.symm eq]

/-! ## Diff and apply -/

/-- One difference between two trees. Paths are relative to the root the
diff was taken at. -/
inductive Change where
  /-- The new tree has this node where the old tree had nothing. -/
  | added (path : Path) (node : Node)
  /-- The old tree had an entry here and the new tree has none. -/
  | removed (path : Path)
  /-- Both trees have an entry here, they differ, and at least one is not a
  directory; `node` is the new one. -/
  | changed (path : Path) (node : Node)
  deriving DecidableEq

/-- The same change, seen from the directory that holds `name`. -/
def Change.under (name : Bytes) : Change → Change
  | .added path node => .added (name :: path) node
  | .removed path => .removed (name :: path)
  | .changed path node => .changed (name :: path) node

/-- The changes that turn one slot into another. Equal slots give none and
are not entered. Two directories are compared name by name, ascending. -/
def diffAt (old new : Option Node) : List Change :=
  if old = new then []
  else
    match old, new with
    | some (.dir oe), some (.dir ne) =>
      (union oe ne).flatMap fun name =>
        (diffAt (find name oe) (find name ne)).map (Change.under name)
    | _, none => [.removed []]
    | none, some node => [.added [] node]
    | some _, some node => [.changed [] node]
termination_by sizeOf old
decreasing_by
  have := sizeOf_find name oe
  simp
  omega

/-- The changes that turn tree `old` into tree `new`, in ascending path
order. -/
def diff (old new : Node) : List Change := diffAt (some old) (some new)

/-- Replays one change. An `added` or `changed` is a `Tree.put`; a `removed`
is a `Tree.remove`. `none` is a refusal. -/
def applyOne (root : Node) : Change → Option Node
  | .added path node => put root path node
  | .removed path => remove root path
  | .changed path node => put root path node

/-- Replays changes in order. `none` when any change is refused. -/
def apply : Node → List Change → Option Node
  | root, [] => some root
  | root, change :: rest =>
    match applyOne root change with
    | some next => apply next rest
    | none => none

/-- Equal slots differ by nothing. -/
theorem diffAt_same (s : Option Node) : diffAt s s = [] := by
  rw [diffAt.eq_def]
  simp

/-- A tree differs from itself by nothing. -/
theorem diff_self (a : Node) : diff a a = [] := diffAt_same _

/-- Two different directories differ by the differences of their slots. -/
theorem diffAt_dirs {oe ne : Entries} (differ : oe ≠ ne) :
    diffAt (some (.dir oe)) (some (.dir ne)) =
      (union oe ne).flatMap fun name =>
        (diffAt (find name oe) (find name ne)).map (Change.under name) := by
  rw [diffAt.eq_def]
  simp [differ]

/-- Two different nodes that are not both directories differ by one
replacement at the root. -/
theorem diff_replace {a b : Node} (differ : a ≠ b)
    (notDirs : ∀ ae be, a = .dir ae → b = .dir be → False) : diff a b = [.changed [] b] := by
  unfold diff
  rw [diffAt.eq_def]
  -- The match reduces to its last case because `notDirs` rules out the first.
  simp only [Option.some.injEq, differ, ↓reduceIte]

/-- Applying two lists in turn is applying their concatenation. -/
theorem apply_append {root mid : Node} {first : List Change} (second : List Change)
    (done : apply root first = some mid) : apply root (first ++ second) = apply mid second := by
  induction first generalizing root with
  | nil =>
    cases done
    rfl
  | cons change rest ih =>
    simp only [apply, List.cons_append] at done ⊢
    cases stepped : applyOne root change with
    | none => simp [stepped] at done
    | some next =>
      simp only [stepped] at done ⊢
      exact ih done

/-- A change applied inside the entry `name` rewrites that entry. -/
theorem applyOne_under {name : Bytes} {es : Entries} {x x' : Node} {change : Change}
    (valid : validName name = true) (found : find name es = some x)
    (done : applyOne x change = some x') :
    applyOne (.dir es) (change.under name) = some (.dir (insert name x' es)) := by
  cases change with
  | added path node => simp_all [applyOne, Change.under, put]
  | changed path node => simp_all [applyOne, Change.under, put]
  | removed path =>
    cases path with
    | nil => simp [applyOne, remove] at done
    | cons head tail => simp_all [applyOne, Change.under, remove]

/-- Changes applied inside the entry `name` rewrite that entry and leave
every other name of the directory alone. -/
theorem apply_under {name : Bytes} (valid : validName name = true) {changes : List Change}
    {es : Entries} {x y : Node} (sorted : Sorted es) (found : find name es = some x)
    (done : apply x changes = some y) :
    ∃ es', apply (.dir es) (changes.map (Change.under name)) = some (.dir es') ∧ Sorted es' ∧
      ∀ k, find k es' = if k = name then some y else find k es := by
  induction changes generalizing es x with
  | nil =>
    cases done
    refine ⟨es, rfl, sorted, fun k => ?_⟩
    by_cases eq : k = name
    · simp [eq, found]
    · simp [eq]
  | cons change rest ih =>
    simp only [apply] at done
    cases stepped : applyOne x change with
    | none => simp [stepped] at done
    | some x' =>
      simp only [stepped] at done
      obtain ⟨es', applied, sorted', finds⟩ :=
        ih (sorted_insert name x' sorted) (by simp [find_insert]) done
      refine ⟨es', ?_, sorted', fun k => ?_⟩
      · simp only [List.map_cons, apply, applyOne_under valid found stepped]
        exact applied
      · rw [finds k, find_insert]
        by_cases eq : k = name <;> simp [eq]

/-- Groups of changes, one group per distinct name, each of which sets its
own name's slot to a target, together set every listed slot to its target
and leave the rest of the directory alone. -/
theorem apply_groups (group : Bytes → List Change) (target : Bytes → Option Node)
    {ns : List Bytes} (distinct : ns.Nodup) {es : Entries} (sorted : Sorted es)
    (step : ∀ n ∈ ns, ∀ es', Sorted es' → find n es' = find n es →
      ∃ es'', apply (.dir es') (group n) = some (.dir es'') ∧ Sorted es'' ∧
        ∀ k, find k es'' = if k = n then target n else find k es') :
    ∃ es', apply (.dir es) (ns.flatMap group) = some (.dir es') ∧ Sorted es' ∧
      ∀ k, find k es' = if k ∈ ns then target k else find k es := by
  induction ns generalizing es with
  | nil => exact ⟨es, rfl, sorted, fun k => by simp⟩
  | cons n rest ih =>
    obtain ⟨notIn, distinctRest⟩ := List.nodup_cons.mp distinct
    obtain ⟨es₁, applied₁, sorted₁, finds₁⟩ := step n List.mem_cons_self es sorted rfl
    have step' : ∀ m ∈ rest, ∀ es', Sorted es' → find m es' = find m es₁ →
        ∃ es'', apply (.dir es') (group m) = some (.dir es'') ∧ Sorted es'' ∧
          ∀ k, find k es'' = if k = m then target m else find k es' := by
      intro m inRest es' sorted' same
      have ne : m ≠ n := fun eq => notIn (eq ▸ inRest)
      refine step m (List.mem_cons_of_mem _ inRest) es' sorted' ?_
      rw [same, finds₁ m]
      simp [ne]
    obtain ⟨es₂, applied₂, sorted₂, finds₂⟩ := ih distinctRest sorted₁ step'
    refine ⟨es₂, ?_, sorted₂, fun k => ?_⟩
    · rw [List.flatMap_cons, apply_append _ applied₁]
      exact applied₂
    · rw [finds₂ k, finds₁ k]
      by_cases inRest : k ∈ rest
      · simp [inRest]
      · by_cases eq : k = n <;> simp [inRest, eq]

/-- Applying the diff of two canonical trees to the first gives the second.
A diff is a complete, replayable description of the difference. -/
theorem apply_diff {a b : Node} (ca : Canonical a) (cb : Canonical b) :
    apply a (diff a b) = some b := by
  have replace : ∀ a b : Node, a ≠ b → (∀ ae be, a = .dir ae → b = .dir be → False) →
      apply a (diff a b) = some b := by
    intro a b differ notDirs
    simp [diff_replace differ notDirs, apply, applyOne, put]
  induction a using Node.induct generalizing b with
  | file e s c =>
    by_cases eq : Node.file e s c = b
    · simp [← eq, diff_self, apply]
    · exact replace _ _ eq fun _ _ h => by cases h
  | symlink t =>
    by_cases eq : Node.symlink t = b
    · simp [← eq, diff_self, apply]
    · exact replace _ _ eq fun _ _ h => by cases h
  | dir ae ih =>
    by_cases eq : Node.dir ae = b
    · simp [← eq, diff_self, apply]
    · cases b with
      | file => exact replace _ _ eq fun _ _ _ h => by cases h
      | symlink => exact replace _ _ eq fun _ _ _ h => by cases h
      | dir be =>
        have differ : ae ≠ be := fun h => eq (h ▸ rfl)
        have ascending := union_sorted ca.sorted cb.sorted
        have distinct : (union ae be).Nodup :=
          List.Pairwise.imp (fun {x y} (lt : x < y) (eq : x = y) => List.lt_irrefl y (eq ▸ lt))
            ascending
        obtain ⟨es', applied, sorted', finds⟩ :=
          apply_groups (fun n => (diffAt (find n ae) (find n be)).map (Change.under n))
            (fun n => find n be) distinct ca.sorted (by
              intro n inUnion es' sorted' same
              have valid := union_valid ca cb inUnion
              cases fa : find n ae with
              | none =>
                cases fb : find n be with
                | none =>
                  refine ⟨es', by simp [diffAt_same, apply], sorted', fun k => ?_⟩
                  by_cases eq : k = n
                  · simp [eq, same, fa]
                  · simp [eq]
                | some y =>
                  refine ⟨insert n y es', ?_, sorted_insert n y sorted', fun k =>
                    find_insert n k y es'⟩
                  rw [diffAt.eq_def]
                  simp [apply, applyOne, Change.under, put, valid, same, fa]
              | some x =>
                cases fb : find n be with
                | none =>
                  refine ⟨erase n es', ?_, sorted_erase n sorted', fun k => find_erase n k es'⟩
                  rw [diffAt.eq_def]
                  simp [apply, applyOne, Change.under, remove, same, fa]
                | some y =>
                  exact apply_under valid sorted' (same.trans fa)
                    (ih n x (mem_of_find fa) (ca.find fa) (cb.find fb)))
        rw [diff, diffAt_dirs differ, applied]
        have equal : es' = be := by
          refine canonical_unique sorted' cb.sorted (funext fun k => ?_)
          simp only [denote, finds k]
          split
          · rfl
          · next notIn =>
            have absent := not_or.mp (mt mem_union.mpr notIn)
            simp only [ne_eq, Decidable.not_not] at absent
            rw [absent.1, absent.2]
        rw [equal]

/-! ## Three-way merge -/

/-- Which side a conflict is resolved to. -/
inductive Side where
  /-- Keep our slot whole. -/
  | ours
  /-- Keep their slot whole. -/
  | theirs
  deriving DecidableEq, Repr

/-- The chosen side's slot. -/
def Side.pick (side : Side) (ours theirs : Option Node) : Option Node :=
  match side with
  | .ours => ours
  | .theirs => theirs

/-- The merge of three slots, resolving each conflict to `side`. The rules
are tried in the order written. An absent result means the merged directory
has no entry under this name. -/
def mergeAt (side : Side) (base ours theirs : Option Node) : Option Node :=
  if ours = theirs then ours
  else if ours = base then theirs
  else if theirs = base then ours
  else
    match ours, theirs with
    | some (.dir oe), some (.dir te) =>
      some (.dir (keyed (union oe te) fun name =>
        mergeAt side (slot base name) (find name oe) (find name te)))
    | _, _ => side.pick ours theirs
termination_by sizeOf ours
decreasing_by
  have := sizeOf_find name oe
  simp
  omega

/-- The paths at which a merge of three slots conflicts, ascending. It makes
the same decisions as `mergeAt`. -/
def conflictsAt (base ours theirs : Option Node) : List Path :=
  if ours = theirs then []
  else if ours = base then []
  else if theirs = base then []
  else
    match ours, theirs with
    | some (.dir oe), some (.dir te) =>
      (union oe te).flatMap fun name =>
        (conflictsAt (slot base name) (find name oe) (find name te)).map (name :: ·)
    | _, _ => [[]]
termination_by sizeOf ours
decreasing_by
  have := sizeOf_find name oe
  simp
  omega

/-- What a merge does about conflicts. -/
inductive Policy where
  /-- Resolve every conflict to our side. -/
  | ours
  /-- Resolve every conflict to their side. -/
  | theirs
  /-- Refuse the merge if anything conflicts. -/
  | fail
  deriving DecidableEq, Repr

/-- The paths at which merging three trees conflicts. -/
def conflicts (base ours theirs : Node) : List Path :=
  conflictsAt (some base) (some ours) (some theirs)

/-- The merged tree with every conflict resolved to `side`. The merge of
three present nodes is always present (`mergeAt_present`). -/
def resolve (side : Side) (base ours theirs : Node) : Node :=
  (mergeAt side (some base) (some ours) (some theirs)).getD ours

/-- Three-way merge of `ours` and `theirs`, which both grew from `base`.
With policy `fail` and at least one conflict the result is the list of
conflicting paths and no tree. -/
def merge (policy : Policy) (base ours theirs : Node) : Except (List Path) Node :=
  match policy with
  | .ours => .ok (resolve .ours base ours theirs)
  | .theirs => .ok (resolve .theirs base ours theirs)
  | .fail =>
    match conflicts base ours theirs with
    | [] => .ok (resolve .ours base ours theirs)
    | path :: more => .error (path :: more)

/-- Both sides changed the slot, and not to the same thing. -/
def Diverge (base ours theirs : Option Node) : Prop := ours ≠ theirs ∧ ours ≠ base ∧ theirs ≠ base

/-- Both slots hold directories. -/
def BothDirs (ours theirs : Option Node) : Prop :=
  ∃ oe te, ours = some (.dir oe) ∧ theirs = some (.dir te)

/-- A path at which the merge of three slots conflicts: the sides diverge
there without both being directories, and at every slot above it they
diverge as two directories. -/
inductive Conflict : Option Node → Option Node → Option Node → Path → Prop where
  /-- The slot itself conflicts. -/
  | here {base ours theirs : Option Node} (diverge : Diverge base ours theirs)
    (notDirs : ¬ BothDirs ours theirs) : Conflict base ours theirs []
  /-- The slot merges as two directories and a name inside conflicts. -/
  | inside {base ours theirs : Option Node} {name : Bytes} {path : Path}
    (diverge : Diverge base ours theirs) (dirs : BothDirs ours theirs)
    (inner : Conflict (slot base name) (slot ours name) (slot theirs name) path) :
    Conflict base ours theirs (name :: path)

/-- Rules 1 to 3: when the sides do not diverge, the result is the side that
changed. -/
theorem mergeAt_settled {b o t : Option Node} (side : Side) (settled : ¬ Diverge b o t) :
    mergeAt side b o t = if o = b then t else o := by
  rw [mergeAt.eq_def]
  by_cases h₁ : o = t
  · simp [h₁]
  · by_cases h₂ : o = b
    · simp [h₂]
    · have h₃ : t = b := Classical.byContradiction fun h₃ => settled ⟨h₁, h₂, h₃⟩
      simp [h₂, h₃]

/-- Rule 4: two diverging directories merge name by name. -/
theorem mergeAt_dirs {b : Option Node} {oe te : Entries} (side : Side)
    (diverge : Diverge b (some (.dir oe)) (some (.dir te))) :
    mergeAt side b (some (.dir oe)) (some (.dir te)) =
      some (.dir (keyed (union oe te) fun name =>
        mergeAt side (slot b name) (find name oe) (find name te))) := by
  rw [mergeAt.eq_def]
  simp only [diverge.1, diverge.2.1, diverge.2.2, ↓reduceIte]

/-- Rule 5: a conflict takes the chosen side. -/
theorem mergeAt_clash {b o t : Option Node} (side : Side) (diverge : Diverge b o t)
    (notDirs : ¬ BothDirs o t) : mergeAt side b o t = side.pick o t := by
  rw [mergeAt.eq_def]
  simp only [diverge.1, diverge.2.1, diverge.2.2, ↓reduceIte]
  split
  · exact absurd ⟨_, _, rfl, rfl⟩ notDirs
  · rfl

/-- Slots that do not diverge have no conflicts. -/
theorem conflictsAt_settled {b o t : Option Node} (settled : ¬ Diverge b o t) :
    conflictsAt b o t = [] := by
  rw [conflictsAt.eq_def]
  by_cases h₁ : o = t
  · simp [h₁]
  · by_cases h₂ : o = b
    · simp [h₂]
    · have h₃ : t = b := Classical.byContradiction fun h₃ => settled ⟨h₁, h₂, h₃⟩
      simp [h₂, h₃]

/-- The conflicts of two diverging directories are those of their names. -/
theorem conflictsAt_dirs {b : Option Node} {oe te : Entries}
    (diverge : Diverge b (some (.dir oe)) (some (.dir te))) :
    conflictsAt b (some (.dir oe)) (some (.dir te)) =
      (union oe te).flatMap fun name =>
        (conflictsAt (slot b name) (find name oe) (find name te)).map (name :: ·) := by
  rw [conflictsAt.eq_def]
  simp only [diverge.1, diverge.2.1, diverge.2.2, ↓reduceIte]

/-- Diverging slots that are not both directories conflict at the slot. -/
theorem conflictsAt_clash {b o t : Option Node} (diverge : Diverge b o t)
    (notDirs : ¬ BothDirs o t) : conflictsAt b o t = [[]] := by
  rw [conflictsAt.eq_def]
  simp only [diverge.1, diverge.2.1, diverge.2.2, ↓reduceIte]
  split
  · exact absurd ⟨_, _, rfl, rfl⟩ notDirs
  · rfl

/-- The merge of two present nodes is present: a merge of trees is a tree. -/
theorem mergeAt_present (side : Side) (b : Option Node) (o t : Node) :
    ∃ r, mergeAt side b (some o) (some t) = some r := by
  by_cases diverge : Diverge b (some o) (some t)
  · by_cases dirs : BothDirs (some o) (some t)
    · obtain ⟨oe, te, ho, ht⟩ := dirs
      cases ho
      cases ht
      exact ⟨_, mergeAt_dirs side diverge⟩
    · rw [mergeAt_clash side diverge dirs]
      cases side <;> exact ⟨_, rfl⟩
  · rw [mergeAt_settled side diverge]
    split <;> exact ⟨_, rfl⟩

/-- Merging canonical slots gives a canonical slot. -/
theorem mergeAt_canonical (side : Side) (o : Option Node) : ∀ b t : Option Node,
    CanonicalSlot b → CanonicalSlot o → CanonicalSlot t → CanonicalSlot (mergeAt side b o t) := by
  induction o using slot_induct with
  | leaf o notDir =>
    intro b t _ co ct
    by_cases diverge : Diverge b o t
    · rw [mergeAt_clash side diverge fun ⟨oe, _, ho, _⟩ => notDir oe ho]
      cases side
      · exact co
      · exact ct
    · rw [mergeAt_settled side diverge]
      split
      · exact ct
      · exact co
  | dir oe ih =>
    intro b t cb co ct
    by_cases diverge : Diverge b (some (.dir oe)) t
    · by_cases dirs : BothDirs (some (.dir oe)) t
      · obtain ⟨oe', te, ho, ht⟩ := dirs
        cases ho
        subst ht
        rw [mergeAt_dirs side diverge]
        intro x eq
        cases eq
        have canonO := co _ rfl
        have canonT := ct _ rfl
        refine .dir _ (keyed_sorted _ (union_sorted canonO.sorted canonT.sorted)) ?_ ?_
        · intro n x mem
          exact union_valid canonO canonT (mem_keyed mem).1
        · intro n x mem
          exact ih n (slot b n) (find n te) (canonical_slot cb n)
            (fun y found => canonO.find found) (fun y found => canonT.find found) x
            (mem_keyed mem).2
      · rw [mergeAt_clash side diverge dirs]
        cases side
        · exact co
        · exact ct
    · rw [mergeAt_settled side diverge]
      split
      · exact ct
      · exact co

/-- The merged directory holds, under each name, the merge of the three
slots of that name. -/
theorem mergeAt_slot {b : Option Node} {oe te : Entries} (side : Side)
    (diverge : Diverge b (some (.dir oe)) (some (.dir te))) (so : Sorted oe) (st : Sorted te)
    (name : Bytes) :
    slot (mergeAt side b (some (.dir oe)) (some (.dir te))) name =
      mergeAt side (slot b name) (find name oe) (find name te) := by
  rw [mergeAt_dirs side diverge]
  simp only [slot, entries, find_keyed _ (union_sorted so st)]
  split
  · rfl
  · next notIn =>
    have absent := not_or.mp (mt mem_union.mpr notIn)
    simp only [ne_eq, Decidable.not_not] at absent
    rw [absent.1, absent.2, mergeAt_settled side fun d => d.1 rfl]
    simp

/-- A conflict lies in slots that diverge. -/
theorem Conflict.diverge {b o t : Option Node} {path : Path} (conflict : Conflict b o t path) :
    Diverge b o t := by
  cases conflict with
  | here diverge _ => exact diverge
  | inside diverge _ _ => exact diverge

/-- `conflictsAt` lists exactly the conflicting paths. -/
theorem mem_conflictsAt (o : Option Node) : ∀ (b t : Option Node) (path : Path),
    path ∈ conflictsAt b o t ↔ Conflict b o t path := by
  have clash : ∀ {b o t : Option Node}, ¬ BothDirs o t → ∀ path : Path,
      path ∈ conflictsAt b o t ↔ Conflict b o t path := by
    intro b o t notDirs path
    by_cases diverge : Diverge b o t
    · rw [conflictsAt_clash diverge notDirs]
      constructor
      · intro mem
        cases List.mem_singleton.mp mem
        exact .here diverge notDirs
      · intro conflict
        cases conflict with
        | here => exact List.mem_singleton.mpr rfl
        | inside _ dirs _ => exact absurd dirs notDirs
    · rw [conflictsAt_settled diverge]
      exact ⟨fun mem => absurd mem List.not_mem_nil, fun conflict =>
          absurd conflict.diverge diverge⟩
  induction o using slot_induct with
  | leaf o notDir => exact fun b t => clash fun ⟨oe, _, ho, _⟩ => notDir oe ho
  | dir oe ih =>
    intro b t path
    by_cases dirs : BothDirs (some (.dir oe)) t
    · by_cases diverge : Diverge b (some (.dir oe)) t
      · obtain ⟨oe', te, ho, ht⟩ := dirs
        cases ho
        subst ht
        rw [conflictsAt_dirs diverge]
        simp only [List.mem_flatMap, List.mem_map]
        constructor
        · rintro ⟨n, _, rest, inside, rfl⟩
          exact .inside diverge ⟨_, _, rfl, rfl⟩ ((ih n _ _ rest).mp inside)
        · intro conflict
          cases conflict with
          | here _ notDirs => exact absurd ⟨_, _, rfl, rfl⟩ notDirs
          | @inside _ _ _ n rest _ _ inside =>
            refine ⟨n, ?_, rest, (ih n _ _ rest).mpr inside, rfl⟩
            apply mem_union.mpr
            apply Classical.byContradiction
            intro none
            have absent := not_or.mp none
            simp only [ne_eq, Decidable.not_not] at absent
            exact inside.diverge.1 (by simp [slot, entries, absent.1, absent.2])
      · rw [conflictsAt_settled diverge]
        exact ⟨fun mem => absurd mem List.not_mem_nil, fun conflict =>
          absurd conflict.diverge diverge⟩
    · exact clash dirs path

/-- Without conflicts the side does not matter: the merge is determined by
the three trees alone. -/
theorem mergeAt_side (o : Option Node) : ∀ b t : Option Node, conflictsAt b o t = [] →
    mergeAt .ours b o t = mergeAt .theirs b o t := by
  have clash : ∀ {b o t : Option Node}, ¬ BothDirs o t → conflictsAt b o t = [] →
      mergeAt .ours b o t = mergeAt .theirs b o t := by
    intro b o t notDirs clean
    by_cases diverge : Diverge b o t
    · simp [conflictsAt_clash diverge notDirs] at clean
    · rw [mergeAt_settled _ diverge, mergeAt_settled _ diverge]
  induction o using slot_induct with
  | leaf o notDir => exact fun b t => clash fun ⟨oe, _, ho, _⟩ => notDir oe ho
  | dir oe ih =>
    intro b t clean
    by_cases dirs : BothDirs (some (.dir oe)) t
    · by_cases diverge : Diverge b (some (.dir oe)) t
      · obtain ⟨oe', te, ho, ht⟩ := dirs
        cases ho
        subst ht
        rw [conflictsAt_dirs diverge] at clean
        rw [mergeAt_dirs _ diverge, mergeAt_dirs _ diverge]
        have same : ∀ n ∈ union oe te,
            mergeAt .ours (slot b n) (find n oe) (find n te) =
              mergeAt .theirs (slot b n) (find n oe) (find n te) := by
          intro n inUnion
          apply ih n
          have none := List.flatMap_eq_nil_iff.mp clean n inUnion
          exact List.map_eq_nil_iff.mp none
        rw [keyed_congr same]
      · rw [mergeAt_settled _ diverge, mergeAt_settled _ diverge]
    · exact clash dirs clean

/-- In a merge without conflicts, a path our side left as in the base reads
as on their side. -/
theorem mergeAt_takes_theirs (side : Side) (path : Path) : ∀ b o t : Option Node,
    CanonicalSlot o → CanonicalSlot t → conflictsAt b o t = [] → walk o path = walk b path →
    walk (mergeAt side b o t) path = walk t path := by
  induction path with
  | nil =>
    intro b o t _ _ _ unchanged
    have eq : o = b := unchanged
    rw [mergeAt_settled side fun diverge => diverge.2.1 eq]
    simp [eq, walk]
  | cons name rest ih =>
    intro b o t co ct clean unchanged
    by_cases diverge : Diverge b o t
    · by_cases dirs : BothDirs o t
      · obtain ⟨oe, te, ho, ht⟩ := dirs
        subst ho ht
        have canonO := co _ rfl
        have canonT := ct _ rfl
        rw [conflictsAt_dirs diverge] at clean
        simp only [walk, mergeAt_slot side diverge canonO.sorted canonT.sorted]
        refine ih _ _ _ (fun y found => canonO.find found) (fun y found => canonT.find found) ?_
          unchanged
        by_cases inUnion : name ∈ union oe te
        · exact List.map_eq_nil_iff.mp (List.flatMap_eq_nil_iff.mp clean name inUnion)
        · have absent := not_or.mp (mt mem_union.mpr inUnion)
          simp only [ne_eq, Decidable.not_not] at absent
          exact conflictsAt_settled fun d => d.1 (absent.1.trans absent.2.symm)
      · simp [conflictsAt_clash diverge dirs] at clean
    · rw [mergeAt_settled side diverge]
      split
      · rfl
      · next changed =>
        by_cases same : o = t
        · rw [same]
        · have eq : t = b := Classical.byContradiction fun h => diverge ⟨same, changed, h⟩
          rw [eq]
          exact unchanged

/-- In a merge without conflicts, a path their side left as in the base
reads as on our side. -/
theorem mergeAt_takes_ours (side : Side) (path : Path) : ∀ b o t : Option Node,
    CanonicalSlot o → CanonicalSlot t → conflictsAt b o t = [] → walk t path = walk b path →
    walk (mergeAt side b o t) path = walk o path := by
  induction path with
  | nil =>
    intro b o t _ _ _ unchanged
    have eq : t = b := unchanged
    rw [mergeAt_settled side fun diverge => diverge.2.2 eq]
    split
    · next same => simp [walk, eq, same]
    · rfl
  | cons name rest ih =>
    intro b o t co ct clean unchanged
    by_cases diverge : Diverge b o t
    · by_cases dirs : BothDirs o t
      · obtain ⟨oe, te, ho, ht⟩ := dirs
        subst ho ht
        have canonO := co _ rfl
        have canonT := ct _ rfl
        rw [conflictsAt_dirs diverge] at clean
        simp only [walk, mergeAt_slot side diverge canonO.sorted canonT.sorted]
        refine ih _ _ _ (fun y found => canonO.find found) (fun y found => canonT.find found) ?_
          unchanged
        by_cases inUnion : name ∈ union oe te
        · exact List.map_eq_nil_iff.mp (List.flatMap_eq_nil_iff.mp clean name inUnion)
        · have absent := not_or.mp (mt mem_union.mpr inUnion)
          simp only [ne_eq, Decidable.not_not] at absent
          exact conflictsAt_settled fun d => d.1 (absent.1.trans absent.2.symm)
      · simp [conflictsAt_clash diverge dirs] at clean
    · rw [mergeAt_settled side diverge]
      split
      · next same => rw [same, unchanged]
      · rfl

/-! ## Laws of `merge` -/

/-- With no conflicts, every policy gives the same tree. -/
theorem merge_clean {policy : Policy} {b o t : Node} (clean : conflicts b o t = []) :
    merge policy b o t = .ok (resolve .ours b o t) := by
  cases policy with
  | ours => rfl
  | theirs => simp [merge, resolve, mergeAt_side _ _ _ clean]
  | fail => simp [merge, clean]

/-- If our side did not change anything, the merge is their tree. -/
theorem merge_unchanged_ours (policy : Policy) (b t : Node) : merge policy b b t = .ok t := by
  have settled : ¬ Diverge (some b) (some b) (some t) := fun diverge => diverge.2.1 rfl
  rw [merge_clean (conflictsAt_settled settled)]
  simp [resolve, mergeAt_settled _ settled]

/-- If their side did not change anything, the merge is our tree. -/
theorem merge_unchanged_theirs (policy : Policy) (b o : Node) : merge policy b o b = .ok o := by
  have settled : ¬ Diverge (some b) (some o) (some b) := fun diverge => diverge.2.2 rfl
  rw [merge_clean (conflictsAt_settled settled)]
  simp only [resolve, mergeAt_settled _ settled]
  split
  · next same => simp [Option.some.inj same]
  · rfl

/-- If both sides made the same tree, the merge is that tree. -/
theorem merge_same (policy : Policy) (b x : Node) : merge policy b x x = .ok x := by
  have settled : ¬ Diverge (some b) (some x) (some x) := fun diverge => diverge.1 rfl
  rw [merge_clean (conflictsAt_settled settled)]
  simp only [resolve, mergeAt_settled _ settled]
  split <;> rfl

/-- Merging canonical trees gives a canonical tree. -/
theorem merge_canonical {policy : Policy} {b o t r : Node} (cb : Canonical b) (co : Canonical o)
    (ct : Canonical t) (done : merge policy b o t = .ok r) : Canonical r := by
  have slots : ∀ {x : Node}, Canonical x → CanonicalSlot (some x) := by
    intro x canon y eq
    cases eq
    exact canon
  have resolved : ∀ side, Canonical (resolve side b o t) := by
    intro side
    obtain ⟨m, eq⟩ := mergeAt_present side (some b) o t
    have canon := mergeAt_canonical side (some o) (some b) (some t) (slots cb) (slots co) (slots ct)
    simp only [resolve, eq, Option.getD_some]
    exact canon m eq
  cases policy with
  | ours =>
    cases done
    exact resolved .ours
  | theirs =>
    cases done
    exact resolved .theirs
  | fail =>
    simp only [merge] at done
    split at done
    · cases done
      exact resolved .ours
    · cases done

/-- With policy `ours` or `theirs` a merge never fails. -/
theorem merge_total {policy : Policy} (resolving : policy ≠ .fail) (b o t : Node) :
    ∃ r, merge policy b o t = .ok r := by
  cases policy with
  | ours => exact ⟨_, rfl⟩
  | theirs => exact ⟨_, rfl⟩
  | fail => exact absurd rfl resolving

/-- Policy `fail` refuses with exactly the output of `conflicts`. -/
theorem merge_fail_error {b o t : Node} {paths : List Path}
    (refused : merge .fail b o t = .error paths) : paths = conflicts b o t ∧ paths ≠ [] := by
  simp only [merge] at refused
  split at refused
  · cases refused
  · next path more eq =>
    cases refused
    exact ⟨eq.symm, by simp⟩

/-- Policy `fail` refuses exactly when some path conflicts. -/
theorem merge_fail_iff (b o t : Node) :
    (∃ paths, merge .fail b o t = .error paths) ↔
      ∃ path, Conflict (some b) (some o) (some t) path := by
  constructor
  · rintro ⟨paths, refused⟩
    obtain ⟨eq, nonempty⟩ := merge_fail_error refused
    obtain ⟨path, mem⟩ := List.exists_mem_of_ne_nil paths nonempty
    have mem' : path ∈ conflicts b o t := eq ▸ mem
    exact ⟨path, (mem_conflictsAt _ _ _ path).mp mem'⟩
  · rintro ⟨path, conflict⟩
    have mem : path ∈ conflicts b o t := (mem_conflictsAt _ _ _ path).mpr conflict
    simp only [merge]
    split
    · next eq => simp [eq] at mem
    · exact ⟨_, rfl⟩

/-- The paths a refused merge returns are exactly the conflicting paths. -/
theorem merge_fail_paths {b o t : Node} {paths : List Path}
    (refused : merge .fail b o t = .error paths) (path : Path) :
    path ∈ paths ↔ Conflict (some b) (some o) (some t) path := by
  rw [(merge_fail_error refused).1]
  exact mem_conflictsAt _ _ _ path

/-- In a merge without conflicts, a path our side left as in the base reads
as in their tree: their change is in the result. -/
theorem merge_takes_theirs {policy : Policy} {b o t r : Node} (co : Canonical o)
    (ct : Canonical t) (clean : conflicts b o t = []) (done : merge policy b o t = .ok r)
    {path : Path} (unchanged : lookup o path = lookup b path) : lookup r path = lookup t path := by
  rw [merge_clean clean] at done
  cases done
  obtain ⟨m, eq⟩ := mergeAt_present .ours (some b) o t
  have taken := mergeAt_takes_theirs .ours path (some b) (some o) (some t)
    (fun _ h => Option.some.inj h ▸ co) (fun _ h => Option.some.inj h ▸ ct) clean
    (by simpa [walk_some] using unchanged)
  simpa [resolve, eq, walk_some] using taken

/-- In a merge without conflicts, a path their side left as in the base
reads as in our tree: our change is in the result. -/
theorem merge_takes_ours {policy : Policy} {b o t r : Node} (co : Canonical o)
    (ct : Canonical t) (clean : conflicts b o t = []) (done : merge policy b o t = .ok r)
    {path : Path} (unchanged : lookup t path = lookup b path) : lookup r path = lookup o path := by
  rw [merge_clean clean] at done
  cases done
  obtain ⟨m, eq⟩ := mergeAt_present .ours (some b) o t
  have taken := mergeAt_takes_ours .ours path (some b) (some o) (some t)
    (fun _ h => Option.some.inj h ▸ co) (fun _ h => Option.some.inj h ▸ ct) clean
    (by simpa [walk_some] using unchanged)
  simpa [resolve, eq, walk_some] using taken

/-- `names` is commutative for any two lists of byte strings. -/
theorem names_comm (xs ys : List Bytes) : names xs ys = names ys xs := by
  fun_induction names xs ys with
  | case1 ys => cases ys <;> simp [names]
  | case2 x xs => simp [names]
  | case3 x xs y ys lt ih =>
    have notGt : ¬ y < x := fun h => List.lt_irrefl x (List.lt_trans lt h)
    conv => rhs; rw [names]
    simp only [notGt, lt, ↓reduceIte]
    rw [ih]
  | case4 x xs y ys notLt lt ih =>
    conv => rhs; rw [names]
    simp only [lt, ↓reduceIte]
    rw [ih]
  | case5 x xs y ys notLt notGt ih =>
    have eq : x = y := List.le_antisymm (List.not_lt.mp notGt) (List.not_lt.mp notLt)
    subst eq
    conv => rhs; rw [names]
    simp only [List.lt_irrefl, ↓reduceIte]
    rw [ih]

/-- The union of two directories' names is commutative. -/
theorem union_comm (a b : Entries) : union a b = union b a :=
  names_comm _ _

private theorem diverge_symm {b o t : Option Node} : Diverge b o t ↔ Diverge b t o :=
  ⟨fun ⟨h1, h2, h3⟩ => ⟨h1.symm, h3, h2⟩, fun ⟨h1, h2, h3⟩ => ⟨h1.symm, h3, h2⟩⟩

private theorem bothDirs_symm {o t : Option Node} : BothDirs o t ↔ BothDirs t o :=
  ⟨fun ⟨oe, te, ho, ht⟩ => ⟨te, oe, ht, ho⟩, fun ⟨te, oe, ht, ho⟩ => ⟨oe, te, ho, ht⟩⟩

/-- `conflictsAt` is commutative in `ours` and `theirs`. -/
theorem conflictsAt_comm (o : Option Node) : ∀ (b t : Option Node),
    conflictsAt b o t = conflictsAt b t o := by
  induction o using slot_induct with
  | leaf o notDir =>
    intro b t
    by_cases diverge : Diverge b o t
    · have notDirs : ¬ BothDirs o t := fun ⟨oe, _, ho, _⟩ => notDir oe ho
      rw [conflictsAt_clash diverge notDirs,
        conflictsAt_clash (diverge_symm.mp diverge) (mt bothDirs_symm.mp notDirs)]
    · rw [conflictsAt_settled diverge, conflictsAt_settled (mt diverge_symm.mpr diverge)]
  | dir oe ih =>
    intro b t
    by_cases diverge : Diverge b (some (.dir oe)) t
    · by_cases dirs : BothDirs (some (.dir oe)) t
      · obtain ⟨oe', te, ho, ht⟩ := dirs
        cases ho
        subst ht
        rw [conflictsAt_dirs diverge, conflictsAt_dirs (diverge_symm.mp diverge), union_comm oe te]
        congr 1
        funext n
        rw [ih n (slot b n) (find n te)]
      · rw [conflictsAt_clash diverge dirs,
          conflictsAt_clash (diverge_symm.mp diverge) (mt bothDirs_symm.mp dirs)]
    · rw [conflictsAt_settled diverge, conflictsAt_settled (mt diverge_symm.mpr diverge)]

/-- Without conflicts, `mergeAt .ours` is commutative in `ours` and `theirs`. -/
theorem mergeAt_comm (o : Option Node) : ∀ (b t : Option Node),
    conflictsAt b o t = [] → mergeAt .ours b o t = mergeAt .ours b t o := by
  have settled_comm : ∀ {b o t : Option Node}, ¬ Diverge b o t →
      mergeAt .ours b o t = mergeAt .ours b t o := by
    intro b o t settled
    rw [mergeAt_settled .ours settled, mergeAt_settled .ours (mt diverge_symm.mpr settled)]
    by_cases h1 : o = t
    · subst h1; simp
    · by_cases h2 : o = b
      · by_cases h3 : t = b
        · exact absurd (h2.trans h3.symm) h1
        · simp [h2, h3]
      · have h3 : t = b := Classical.byContradiction fun h3 => settled ⟨h1, h2, h3⟩
        simp [h2, h3]
  induction o using slot_induct with
  | leaf o notDir =>
    intro b t clean
    by_cases diverge : Diverge b o t
    · exfalso
      have notDirs : ¬ BothDirs o t := fun ⟨oe, _, ho, _⟩ => notDir oe ho
      rw [conflictsAt_clash diverge notDirs] at clean
      cases clean
    · exact settled_comm diverge
  | dir oe ih =>
    intro b t clean
    by_cases diverge : Diverge b (some (.dir oe)) t
    · by_cases dirs : BothDirs (some (.dir oe)) t
      · obtain ⟨oe', te, ho, ht⟩ := dirs
        cases ho
        subst ht
        rw [conflictsAt_dirs diverge] at clean
        rw [mergeAt_dirs .ours diverge, mergeAt_dirs .ours (diverge_symm.mp diverge), union_comm oe te]
        congr 2
        refine keyed_congr fun n inUnion => ?_
        have inUnion' : n ∈ union oe te := by rwa [union_comm]
        have subClean : conflictsAt (slot b n) (find n oe) (find n te) = [] :=
          List.map_eq_nil_iff.mp (List.flatMap_eq_nil_iff.mp clean n inUnion')
        exact ih n (slot b n) (find n te) subClean
      · exfalso
        rw [conflictsAt_clash diverge dirs] at clean
        cases clean
    · exact settled_comm diverge

/-- Three-way merge with policy `fail` is commutative: swapping `ours` and
`theirs` yields the exact same merged tree or exact same conflict path list. -/
theorem merge_comm (b o t : Node) : merge .fail b o t = merge .fail b t o := by
  simp only [merge]
  have hConf : conflicts b o t = conflicts b t o := conflictsAt_comm (some o) (some b) (some t)
  rw [hConf]
  cases hC : conflicts b t o with
  | cons p ps => rfl
  | nil =>
    have clean : conflictsAt (some b) (some o) (some t) = [] := hConf.trans hC
    have hM : mergeAt .ours (some b) (some o) (some t) = mergeAt .ours (some b) (some t) (some o) :=
      mergeAt_comm (some o) (some b) (some t) clean
    obtain ⟨r, hr⟩ := mergeAt_present .ours (some b) o t
    have hr' : mergeAt .ours (some b) (some t) (some o) = some r := hM.symm.trans hr
    simp [resolve, hr, hr']

/-- A slot is size-consistent when the node it holds, if any, is `SizeConsistent`. -/
def SizeConsistentSlot (cs : ContentRef → Option Nat) (s : Option Node) : Prop :=
  ∀ x, s = some x → SizeConsistent cs x

/-- The slots of a size-consistent slot are size-consistent. -/
theorem sizeConsistent_slot {cs : ContentRef → Option Nat} {parent : Option Node}
    (ok : SizeConsistentSlot cs parent) (name : Bytes) :
    SizeConsistentSlot cs (slot parent name) := by
  intro x found
  cases parent with
  | none => simp [slot, entries, find] at found
  | some node =>
    cases node with
    | dir es => exact (ok _ rfl).find found
    | file => simp [slot, entries, find] at found
    | symlink => simp [slot, entries, find] at found

/-- Merging size-consistent slots gives a size-consistent slot. -/
theorem mergeAt_sizeConsistent {cs : ContentRef → Option Nat} (side : Side) (o : Option Node) :
    ∀ b t : Option Node,
      SizeConsistentSlot cs b → SizeConsistentSlot cs o → SizeConsistentSlot cs t →
      SizeConsistentSlot cs (mergeAt side b o t) := by
  induction o using slot_induct with
  | leaf o notDir =>
    intro b t _ so st
    by_cases diverge : Diverge b o t
    · rw [mergeAt_clash side diverge fun ⟨oe, _, ho, _⟩ => notDir oe ho]
      cases side
      · exact so
      · exact st
    · rw [mergeAt_settled side diverge]
      split
      · exact st
      · exact so
  | dir oe ih =>
    intro b t sb so st
    by_cases diverge : Diverge b (some (.dir oe)) t
    · by_cases dirs : BothDirs (some (.dir oe)) t
      · obtain ⟨oe', te, ho, ht⟩ := dirs
        cases ho
        subst ht
        rw [mergeAt_dirs side diverge]
        intro x eq
        cases eq
        have okO := so _ rfl
        have okT := st _ rfl
        refine .dir _ fun n x mem => ?_
        exact ih n (slot b n) (find n te) (sizeConsistent_slot sb n)
          (fun y found => okO.find found) (fun y found => okT.find found) x
          (mem_keyed mem).2
      · rw [mergeAt_clash side diverge dirs]
        cases side
        · exact so
        · exact st
    · rw [mergeAt_settled side diverge]
      split
      · exact st
      · exact so

/-- Merging size-consistent trees gives a size-consistent tree under every
merge policy (`ours`, `theirs`, `fail`). -/
theorem merge_sizeConsistent {cs : ContentRef → Option Nat} {policy : Policy} {b o t r : Node}
    (sb : SizeConsistent cs b) (so : SizeConsistent cs o) (st : SizeConsistent cs t)
    (done : merge policy b o t = .ok r) : SizeConsistent cs r := by
  have slots : ∀ {x : Node}, SizeConsistent cs x → SizeConsistentSlot cs (some x) := by
    intro x ok y eq
    cases eq
    exact ok
  have resolved : ∀ side, SizeConsistent cs (resolve side b o t) := by
    intro side
    obtain ⟨m, eq⟩ := mergeAt_present side (some b) o t
    have ok := mergeAt_sizeConsistent side (some o) (some b) (some t) (slots sb) (slots so) (slots st)
    simp only [resolve, eq, Option.getD_some]
    exact ok m eq
  cases policy with
  | ours =>
    cases done
    exact resolved .ours
  | theirs =>
    cases done
    exact resolved .theirs
  | fail =>
    simp only [merge] at done
    split at done
    · cases done
      exact resolved .ours
    · cases done

end Terrane.Algebra
