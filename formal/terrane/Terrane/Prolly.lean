import Terrane.Tree

/-!
# The storage shape of one directory

A directory is stored as a search tree over its entries in name order, so
that a lookup reads one node per level and an edit rewrites one path from a
leaf node to the root. This module fixes which entries go in which node. The
byte encoding of a node is another module's; it encodes the nodes this
module lays out.

A level is a sequence of items cut into nodes. Level 0 holds the entries.
Level L+1 holds one item per node of level L, named by the last name in that
node. Levels are stacked until one has a single node: the root.

The cut rule is stateless. Reading a level left to right, an item ends its
node when

* the level is below `Profile.naturalLevels` and `boundary level name` holds
  (a *natural* cut, a function of the name alone), or
* the node now holds `limit` items (a *forced* cut).

The items after the last cut form the final node. An empty directory is one
empty level-0 node; no other node is empty.

Because a natural cut looks at one name and a forced cut at a count from the
previous cut, the shape depends on the entry names and nothing else: not on
the order of the edits that produced the directory, and not on the entries'
contents. Equal directories therefore have equal node sequences, equal node
identifiers, and one root identifier, and an edit rewrites only the nodes
from the one it touches to the next natural cut at each level.

Natural cuts stop at level `naturalLevels`. Above it only forced cuts apply,
every node but the last of a level is full, and each level has at most half
as many nodes as the one below. Without this stop a set of names that are
boundaries at every level would never reach a single node; with it the
height is bounded for every input. Below that level a level never has more
nodes than items, so it never grows.

An implementation inserts or removes an entry by re-cutting from the start
of the node that holds the edit until its cuts line up with the old ones
(`cut_edit`), then repeats one level up with the changed node summaries.

Theorems:

* `cut_flatten`: the nodes of a level, concatenated, are its items in order.
* `cut_nonempty`, `cut_bounded`: no node of a cut is empty and none exceeds
  the limit.
* `cut_append`: the nodes completed inside a prefix do not depend on what
  follows it.
* `cut_edit`, `cut_local`: replacing any run of items leaves every node
  completed before the run unchanged, and every node after the first
  natural cut that follows the run unchanged.
* `cut_map`: cutting entries by their names is cutting the names.
* `cut_length`, `cut_quiet`: a level has no more nodes than items, and with
  forced cuts only at most half as many, rounded up.
* `build_leaves`, `build_stacked`: the bottom level holds the names in
  order, and each higher level holds the last names of the nodes below.
* `build_bounded`, `build_nonempty`: every node of every level respects the
  limit, and only an empty directory has an empty node.
* `build_root`: the top level is a single node.
* `build_height`: a directory of at most `2 ^ j` entries has at most
  `naturalLevels + j + 1` levels.
* `shape_unique`: canonical directories with the same denotation have the
  same shape.
-/

namespace Terrane.Prolly

/-! ## Cutting one level -/

section Cut

variable {α : Type}

/-- Whether item `x` ends its node, given the items `pending` already in the
node: a natural cut at `x`, or a forced cut because `x` fills the node. -/
def cuts (limit : Nat) (ends : α → Bool) (pending : List α) (x : α) : Bool :=
  ends x || limit ≤ pending.length + 1

/-- The nodes completed while reading `items` into a node that already holds
`pending`. -/
def closed (limit : Nat) (ends : α → Bool) : List α → List α → List (List α)
  | _, [] => []
  | pending, x :: rest =>
    if cuts limit ends pending x then (pending ++ [x]) :: closed limit ends [] rest
    else closed limit ends (pending ++ [x]) rest

/-- The items left in the unfinished node after reading `items` into a node
that already holds `pending`. -/
def residue (limit : Nat) (ends : α → Bool) : List α → List α → List α
  | pending, [] => pending
  | pending, x :: rest =>
    if cuts limit ends pending x then residue limit ends [] rest
    else residue limit ends (pending ++ [x]) rest

/-- The final node of a level: the items after the last cut, if any. -/
def lastNode : List α → List (List α)
  | [] => []
  | x :: rest => [x :: rest]

/-- The nodes of `items` read into a node that already holds `pending`. -/
def cutFrom (limit : Nat) (ends : α → Bool) (pending items : List α) : List (List α) :=
  closed limit ends pending items ++ lastNode (residue limit ends pending items)

/-- The nodes of one level. `ends` is the natural-cut predicate of the level
and `limit` the most items a node holds. -/
def cut (limit : Nat) (ends : α → Bool) (items : List α) : List (List α) :=
  cutFrom limit ends [] items

variable {limit : Nat} {ends : α → Bool}

/-- The final node holds exactly the items left over. -/
theorem lastNode_flatten (node : List α) : (lastNode node).flatten = node := by
  cases node <;> simp [lastNode]

/-- Reading loses and reorders nothing. -/
theorem closed_flatten (pending items : List α) :
    (closed limit ends pending items).flatten ++ residue limit ends pending items =
      pending ++ items := by
  induction items generalizing pending with
  | nil => simp [closed, residue]
  | cons x rest ih =>
    simp only [closed, residue]
    split
    · simp [ih]
    · simp [ih]

/-- The nodes of a level, concatenated, are its items in order. -/
theorem cut_flatten (limit : Nat) (ends : α → Bool) (items : List α) :
    (cut limit ends items).flatten = items := by
  simp [cut, cutFrom, lastNode_flatten, closed_flatten]

/-- No completed node is empty. -/
theorem closed_nonempty (pending items : List α) :
    ∀ node ∈ closed limit ends pending items, node ≠ [] := by
  induction items generalizing pending with
  | nil => simp [closed]
  | cons x rest ih =>
    simp only [closed]
    split
    · intro node mem
      rcases List.mem_cons.mp mem with eq | inRest
      · simp [eq]
      · exact ih [] node inRest
    · exact ih _

/-- No node of a cut is empty. -/
theorem cut_nonempty (limit : Nat) (ends : α → Bool) (items : List α) :
    ∀ node ∈ cut limit ends items, node ≠ [] := by
  intro node mem
  rcases List.mem_append.mp mem with inClosed | inLast
  · exact closed_nonempty _ _ node inClosed
  · cases final : residue limit ends [] items with
    | nil => simp [final, lastNode] at inLast
    | cons x rest =>
      simp only [final, lastNode, List.mem_singleton] at inLast
      simp [inLast]

/-- A node that starts below the limit stays within it. -/
theorem closed_bounded (pending items : List α) (room : pending.length < limit) :
    (∀ node ∈ closed limit ends pending items, node.length ≤ limit) ∧
      (residue limit ends pending items).length < limit := by
  induction items generalizing pending with
  | nil => simp [closed, residue, room]
  | cons x rest ih =>
    have positive : ([] : List α).length < limit := by
      simp only [List.length_nil]
      omega
    simp only [closed, residue]
    split
    · refine ⟨fun node mem => ?_, (ih [] positive).2⟩
      rcases List.mem_cons.mp mem with eq | inRest
      · simp only [eq, List.length_append, List.length_singleton]
        omega
      · exact (ih [] positive).1 node inRest
    · next noCut =>
      simp only [cuts, Bool.or_eq_true, decide_eq_true_eq, not_or] at noCut
      exact ih _ (by simp only [List.length_append, List.length_singleton]; omega)

/-- No node of a cut holds more than `limit` items. -/
theorem cut_bounded (ends : α → Bool) (items : List α) (positive : 0 < limit) :
    ∀ node ∈ cut limit ends items, node.length ≤ limit := by
  intro node mem
  have bounds := closed_bounded (ends := ends) [] items positive
  rcases List.mem_append.mp mem with inClosed | inLast
  · exact bounds.1 node inClosed
  · cases final : residue limit ends [] items with
    | nil => simp [final, lastNode] at inLast
    | cons x rest =>
      simp only [final, lastNode, List.mem_singleton] at inLast
      rw [inLast, ← final]
      exact Nat.le_of_lt bounds.2

/-- Reading two runs in turn: the second starts from what the first left. -/
theorem closed_append (pending first second : List α) :
    closed limit ends pending (first ++ second) =
        closed limit ends pending first ++
          closed limit ends (residue limit ends pending first) second ∧
      residue limit ends pending (first ++ second) =
        residue limit ends (residue limit ends pending first) second := by
  induction first generalizing pending with
  | nil => simp [closed, residue]
  | cons x rest ih =>
    simp only [List.cons_append, closed, residue]
    split
    · simp [ih]
    · exact ih _

/-- The nodes completed inside a prefix are the first nodes of the level,
whatever follows the prefix. -/
theorem cut_append (limit : Nat) (ends : α → Bool) (first second : List α) :
    cut limit ends (first ++ second) =
      closed limit ends [] first ++ cutFrom limit ends (residue limit ends [] first) second := by
  simp [cut, cutFrom, closed_append]

/-- A natural cut empties the unfinished node, whatever it held. -/
theorem residue_natural (pending items : List α) {x : α} (natural : ends x = true) :
    residue limit ends pending (items ++ [x]) = [] := by
  rw [(closed_append pending items [x]).2]
  simp [residue, cuts, natural]

/-- Locality of an edit. Split a level as `before ++ run ++ gap ++ x :: after`
where `x` is a natural cut. Its nodes are: the nodes completed inside
`before`; then the nodes that hold the rest of `before`'s unfinished node,
`run`, `gap`, and `x`; then the nodes of `after` cut on their own. Only the
middle group depends on `run`. -/
theorem cut_edit (limit : Nat) (before run gap after : List α) {x : α}
    (natural : ends x = true) :
    cut limit ends (before ++ run ++ gap ++ x :: after) =
      closed limit ends [] before ++
        closed limit ends (residue limit ends [] before) (run ++ gap ++ [x]) ++
          cut limit ends after := by
  have regroup : before ++ run ++ gap ++ x :: after = before ++ ((run ++ gap ++ [x]) ++ after) := by
    simp
  rw [regroup, cut_append, cutFrom, (closed_append _ _ after).1, (closed_append _ _ after).2,
    residue_natural _ _ natural]
  simp [cut, cutFrom]

/-- Replacing a run of items by another (an insert, a removal, a rename, or
many of them) changes only the nodes between the last cut before the run and
the first natural cut after it. -/
theorem cut_local (limit : Nat) (before run run' gap after : List α) {x : α}
    (natural : ends x = true) :
    ∃ kept old new,
      cut limit ends (before ++ run ++ gap ++ x :: after) = kept ++ old ++ cut limit ends after ∧
      cut limit ends (before ++ run' ++ gap ++ x :: after) = kept ++ new ++ cut limit ends after ∧
      kept.flatten ++ old.flatten = before ++ run ++ gap ++ [x] ∧
      kept.flatten ++ new.flatten = before ++ run' ++ gap ++ [x] :=
  ⟨_, _, _, cut_edit limit before run gap after natural,
    cut_edit limit before run' gap after natural,
    by
      have first := closed_flatten (limit := limit) (ends := ends) [] before
      have second := closed_flatten (limit := limit) (ends := ends)
        (residue limit ends [] before) (run ++ gap ++ [x])
      rw [residue_natural _ _ natural] at second
      simp only [List.append_nil, List.nil_append] at first second
      rw [second, ← List.append_assoc, first]
      simp,
    by
      have first := closed_flatten (limit := limit) (ends := ends) [] before
      have second := closed_flatten (limit := limit) (ends := ends)
        (residue limit ends [] before) (run' ++ gap ++ [x])
      rw [residue_natural _ _ natural] at second
      simp only [List.append_nil, List.nil_append] at first second
      rw [second, ← List.append_assoc, first]
      simp⟩

/-- Cutting commutes with a map that the cut predicate factors through. -/
theorem closed_map {β : Type} (f : α → β) (ends : β → Bool) (pending items : List α) :
    closed limit ends (pending.map f) (items.map f) =
        (closed limit (fun x => ends (f x)) pending items).map (List.map f) ∧
      residue limit ends (pending.map f) (items.map f) =
        (residue limit (fun x => ends (f x)) pending items).map f := by
  induction items generalizing pending with
  | nil => simp [closed, residue]
  | cons x rest ih =>
    have step := ih (pending ++ [x])
    have fresh := ih []
    simp only [List.map_append, List.map_cons, List.map_nil] at step fresh
    have same : cuts limit (fun x => ends (f x)) pending x =
        cuts limit ends (pending.map f) (f x) := by
      simp [cuts]
    simp only [List.map_cons, closed, residue, same]
    split
    · simp [fresh.1, fresh.2]
    · exact step

/-- Cutting entries by their names gives the nodes of the cut names: the
shape computed over names is the shape of the stored entries. -/
theorem cut_map {β : Type} (limit : Nat) (f : α → β) (ends : β → Bool) (items : List α) :
    cut limit ends (items.map f) = (cut limit (fun x => ends (f x)) items).map (List.map f) := by
  have mapped := closed_map (limit := limit) f ends [] items
  simp only [List.map_nil] at mapped
  simp only [cut, cutFrom, mapped, List.map_append]
  cases residue limit (fun x => ends (f x)) [] items <;> simp [lastNode]

/-- A level never has more nodes than items. -/
theorem closed_length (pending items : List α) :
    (closed limit ends pending items).length +
        (lastNode (residue limit ends pending items)).length ≤
      items.length + (lastNode pending).length := by
  induction items generalizing pending with
  | nil => simp [closed, residue]
  | cons x rest ih =>
    simp only [closed, residue]
    split
    · have := ih []
      simp only [lastNode, List.length_nil, List.length_cons] at this ⊢
      omega
    · have := ih (pending ++ [x])
      have one : (lastNode (pending ++ [x])).length = 1 := by
        cases pending <;> simp [lastNode]
      simp only [List.length_cons]
      omega

/-- A level never has more nodes than items. -/
theorem cut_length (limit : Nat) (ends : α → Bool) (items : List α) :
    (cut limit ends items).length ≤ items.length := by
  have := closed_length (limit := limit) (ends := ends) [] items
  simpa [cut, cutFrom, lastNode] using this

/-- With forced cuts only, every completed node holds at least two items. -/
theorem closed_quiet (pending items : List α) (two : 2 ≤ limit)
    (quiet : ∀ x ∈ items, ends x = false) :
    2 * (closed limit ends pending items).length + (residue limit ends pending items).length ≤
      pending.length + items.length := by
  induction items generalizing pending with
  | nil => simp [closed, residue]
  | cons x rest ih =>
    have quietRest : ∀ y ∈ rest, ends y = false := fun y mem =>
      quiet y (List.mem_cons_of_mem _ mem)
    simp only [closed, residue]
    split
    · next forced =>
      simp only [cuts, quiet x List.mem_cons_self, Bool.false_or, decide_eq_true_eq] at forced
      have := ih [] quietRest
      simp only [List.length_nil, List.length_cons] at this ⊢
      omega
    · have := ih (pending ++ [x]) quietRest
      simp only [List.length_append, List.length_cons, List.length_nil] at this ⊢
      omega

/-- With forced cuts only, a level has at most half as many nodes as items,
rounded up. -/
theorem cut_quiet (items : List α) (two : 2 ≤ limit) (quiet : ∀ x ∈ items, ends x = false) :
    2 * (cut limit ends items).length ≤ items.length + 1 := by
  have counted := closed_quiet [] items two quiet
  simp only [cut, cutFrom, List.length_append, List.length_nil] at counted ⊢
  cases final : residue limit ends [] items with
  | nil =>
    simp only [final, lastNode, List.length_nil] at counted ⊢
    omega
  | cons y more =>
    simp only [final, lastNode, List.length_cons, List.length_nil] at counted ⊢
    omega

end Cut

/-! ## Stacking levels -/

/-- The parameters of the shape. Every reader and writer of a store uses the
same values. -/
structure Profile where
  /-- The most items one node holds. At least 2. -/
  limit : Nat
  /-- The number of levels, counted from level 0, that honour natural cuts.
  Levels at or above it cut only at the limit. -/
  naturalLevels : Nat
  /-- The natural-cut predicate: whether an item with this name ends its node
  at this level. A function of the level and the name alone. -/
  boundary : Nat → Bytes → Bool

/-- One level: its nodes in order, each node the names of its items. At
level 0 an item's name is the entry's name; above, it is the last name in
the child node it stands for, and the j-th item of the level is the j-th
node of the level below. -/
abbrev Level := List (List Bytes)

/-- A shape: the levels of one directory's tree, level 0 first, root last. -/
abbrev Shape := List Level

/-- Whether a name is a natural cut at a level. -/
def Profile.ends (p : Profile) (level : Nat) (name : Bytes) : Bool :=
  level < p.naturalLevels && p.boundary level name

/-- The name a node is known by one level up: its last. Nodes above an empty
directory do not exist, so the default is never used. -/
def lastName (node : List Bytes) : Bytes := node.getLast?.getD []

/-- Level 0: the cut of the names, or one empty node for an empty
directory. -/
def leaves (p : Profile) (names : List Bytes) : Level :=
  match names with
  | [] => [[]]
  | _ :: _ => cut p.limit (p.ends 0) names

/-- Stacks levels on `nodes`, the nodes of `level`, until one has a single
node. `fuel` bounds the levels added; `build` supplies enough. -/
def stack (p : Profile) : Nat → Nat → Level → Shape
  | 0, _, nodes => [nodes]
  | fuel + 1, level, nodes =>
    if nodes.length ≤ 1 then [nodes]
    else
      nodes :: stack p fuel (level + 1) (cut p.limit (p.ends (level + 1)) (nodes.map lastName))

/-- The shape of a directory with these names, in ascending order. -/
def build (p : Profile) (names : List Bytes) : Shape :=
  stack p (p.naturalLevels + names.length) 0 (leaves p names)

/-- Each level above the first holds the last names of the nodes below. -/
def Stacked : Shape → Prop
  | [] => True
  | [_] => True
  | lower :: upper :: rest => upper.flatten = lower.map lastName ∧ Stacked (upper :: rest)

/-- The bottom level of a stack is the level it was built on. -/
theorem stack_head (p : Profile) (fuel level : Nat) (nodes : Level) :
    ∃ rest, stack p fuel level nodes = nodes :: rest := by
  cases fuel with
  | zero => exact ⟨[], rfl⟩
  | succ fuel =>
    simp only [stack]
    split
    · exact ⟨[], rfl⟩
    · exact ⟨_, rfl⟩

/-- The bottom level holds the directory's names, in order. -/
theorem build_leaves (p : Profile) (names : List Bytes) :
    ∃ rest, build p names = leaves p names :: rest ∧ (leaves p names).flatten = names := by
  obtain ⟨rest, eq⟩ := stack_head p (p.naturalLevels + names.length) 0 (leaves p names)
  refine ⟨rest, eq, ?_⟩
  cases names with
  | nil => rfl
  | cons name more => exact cut_flatten _ _ _

/-- Each level above the first holds the last names of the nodes below. -/
theorem stack_stacked (p : Profile) (fuel level : Nat) (nodes : Level) :
    Stacked (stack p fuel level nodes) := by
  induction fuel generalizing level nodes with
  | zero => trivial
  | succ fuel ih =>
    simp only [stack]
    split
    · trivial
    · obtain ⟨rest, eq⟩ := stack_head p fuel (level + 1)
        (cut p.limit (p.ends (level + 1)) (nodes.map lastName))
      have above := ih (level + 1) (cut p.limit (p.ends (level + 1)) (nodes.map lastName))
      rw [eq] at above ⊢
      exact ⟨cut_flatten _ _ _, above⟩

/-- Each level above the first holds the last names of the nodes below. -/
theorem build_stacked (p : Profile) (names : List Bytes) : Stacked (build p names) :=
  stack_stacked p _ _ _

/-- A property of the first level that every cut has holds at every level. -/
theorem stack_all (p : Profile) (good : Level → Prop)
    (ofCut : ∀ level items, good (cut p.limit (p.ends level) items)) (fuel level : Nat)
    (nodes : Level) (first : good nodes) : ∀ l ∈ stack p fuel level nodes, good l := by
  induction fuel generalizing level nodes with
  | zero =>
    intro l mem
    simp only [stack, List.mem_singleton] at mem
    exact mem ▸ first
  | succ fuel ih =>
    intro l mem
    simp only [stack] at mem
    split at mem
    · simp only [List.mem_singleton] at mem
      exact mem ▸ first
    · rcases List.mem_cons.mp mem with eq | above
      · exact eq ▸ first
      · exact ih _ _ (ofCut _ _) l above

/-- No node of any level holds more than `limit` items. -/
theorem build_bounded (p : Profile) (names : List Bytes) (positive : 0 < p.limit) :
    ∀ level ∈ build p names, ∀ node ∈ level, node.length ≤ p.limit := by
  refine stack_all p (fun l => ∀ node ∈ l, node.length ≤ p.limit)
    (fun level items => cut_bounded _ items positive) _ _ _ ?_
  cases names with
  | nil => simp [leaves]
  | cons name more => exact cut_bounded _ _ positive

/-- Only an empty directory has an empty node. -/
theorem build_nonempty (p : Profile) (names : List Bytes) (some : names ≠ []) :
    ∀ level ∈ build p names, ∀ node ∈ level, node ≠ [] := by
  refine stack_all p (fun l => ∀ node ∈ l, node ≠ [])
    (fun level items => cut_nonempty _ _ items) _ _ _ ?_
  cases names with
  | nil => exact absurd rfl some
  | cons name more => exact cut_nonempty _ _ _

/-- Stacking ends in a single node within the level budget. -/
theorem stack_height (p : Profile) (two : 2 ≤ p.limit) (fuel level : Nat) (nodes : Level) (j : Nat)
    (present : nodes ≠ []) (count : nodes.length ≤ 2 ^ j)
    (enough : p.naturalLevels - level + j ≤ fuel) :
    (stack p fuel level nodes).length ≤ p.naturalLevels - level + j + 1 ∧
      ∃ root, (stack p fuel level nodes).getLast? = some [root] := by
  have single : ∀ nodes : Level, nodes ≠ [] → nodes.length ≤ 1 → ∃ root, nodes = [root] := by
    intro nodes present short
    cases nodes with
    | nil => exact absurd rfl present
    | cons root more =>
      cases more with
      | nil => exact ⟨root, rfl⟩
      | cons _ _ =>
        simp only [List.length_cons] at short
        omega
  induction fuel generalizing level nodes j with
  | zero =>
    have zero : j = 0 := by omega
    subst zero
    obtain ⟨root, eq⟩ := single nodes present (by simpa using count)
    subst eq
    exact ⟨by simp [stack], root, rfl⟩
  | succ fuel ih =>
    simp only [stack]
    split
    · next short =>
      obtain ⟨root, eq⟩ := single nodes present short
      subst eq
      exact ⟨by simp, root, rfl⟩
    · next long =>
      have positive : j ≠ 0 := by
        intro zero
        subst zero
        simp only [Nat.pow_zero] at count
        omega
      obtain ⟨i, rfl⟩ : ∃ i, j = i + 1 := ⟨j - 1, by omega⟩
      have items : nodes.map lastName ≠ [] := by simpa using present
      have presentNext : cut p.limit (p.ends (level + 1)) (nodes.map lastName) ≠ [] := by
        intro empty
        have flat := cut_flatten p.limit (p.ends (level + 1)) (nodes.map lastName)
        rw [empty] at flat
        exact items flat.symm
      have fewer := cut_length p.limit (p.ends (level + 1)) (nodes.map lastName)
      simp only [List.length_map] at fewer
      obtain ⟨rest, headEq⟩ := stack_head p fuel (level + 1)
        (cut p.limit (p.ends (level + 1)) (nodes.map lastName))
      by_cases natural : level + 1 < p.naturalLevels
      · obtain ⟨height, root, top⟩ := ih (level + 1) _ (i + 1) presentNext
          (Nat.le_trans fewer count) (by omega)
        refine ⟨by simp only [List.length_cons]; omega, root, ?_⟩
        rw [headEq] at top ⊢
        simpa using top
      · have quiet : ∀ name ∈ nodes.map lastName, p.ends (level + 1) name = false := by
          intro name _
          simp [Profile.ends, natural]
        have halved := cut_quiet (nodes.map lastName) two quiet
        simp only [List.length_map, Nat.pow_succ] at halved count
        obtain ⟨height, root, top⟩ := ih (level + 1) _ i presentNext (by omega) (by omega)
        refine ⟨by simp only [List.length_cons]; omega, root, ?_⟩
        rw [headEq] at top ⊢
        simpa using top

/-- The level-0 nodes of a directory: at least one, and no more than its
entries unless it is empty. -/
theorem leaves_count (p : Profile) (names : List Bytes) :
    leaves p names ≠ [] ∧ (leaves p names).length ≤ max 1 names.length := by
  cases names with
  | nil => simp [leaves]
  | cons name more =>
    refine ⟨fun empty => ?_, ?_⟩
    · have flat := cut_flatten p.limit (p.ends 0) (name :: more)
      simp only [leaves] at empty
      rw [empty] at flat
      cases flat
    · have := cut_length p.limit (p.ends 0) (name :: more)
      simp only [leaves]
      omega

/-- Height bound: a directory of at most `2 ^ j` entries has at most
`naturalLevels + j + 1` levels, and the top level is a single node. -/
theorem build_height (p : Profile) (two : 2 ≤ p.limit) (names : List Bytes) (j : Nat)
    (count : names.length ≤ 2 ^ j) :
    (build p names).length ≤ p.naturalLevels + j + 1 ∧
      ∃ root, (build p names).getLast? = some [root] := by
  obtain ⟨present, few⟩ := leaves_count p names
  have self : names.length < 2 ^ names.length := Nat.lt_two_pow_self
  have one : 1 ≤ 2 ^ (min j names.length) := Nat.one_le_two_pow
  have fits : (leaves p names).length ≤ 2 ^ (min j names.length) := by
    rcases Nat.le_total j names.length with le | le
    · rw [Nat.min_eq_left le] at one ⊢
      omega
    · rw [Nat.min_eq_right le] at one ⊢
      omega
  obtain ⟨height, root⟩ := stack_height p two (p.naturalLevels + names.length) 0 (leaves p names)
    (min j names.length) present fits (by omega)
  exact ⟨by unfold build; omega, root⟩

/-- The top level is a single node: the root. -/
theorem build_root (p : Profile) (two : 2 ≤ p.limit) (names : List Bytes) :
    ∃ root, (build p names).getLast? = some [root] :=
  (build_height p two names names.length (Nat.le_of_lt Nat.lt_two_pow_self)).2

/-- The shape is a function of the directory's contents: two canonical entry
lists with the same denotation have the same shape, whatever sequence of
edits produced each. -/
theorem shape_unique (p : Profile) {es₁ es₂ : Tree.Entries} (sorted₁ : Tree.Sorted es₁)
    (sorted₂ : Tree.Sorted es₂) (same : Tree.denote es₁ = Tree.denote es₂) :
    build p (es₁.map (·.1)) = build p (es₂.map (·.1)) := by
  rw [Tree.canonical_unique sorted₁ sorted₂ same]

end Terrane.Prolly
