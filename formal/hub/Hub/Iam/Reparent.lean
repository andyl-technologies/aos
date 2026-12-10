import Hub.Iam.Gate

/-!
# Moving a scope under another parent

A project can be moved under another project of its organization, and a
registry or a cache under another project. Scope identities do not encode
their parents, so no grant, credential, or claim is rewritten by a move. What
changes is inheritance: the ancestor closure of the moved scope and of
everything beneath it. This module specifies the move and proves that
inheritance changes all at once.

## The protocol

The gate reads a target's ancestor closure from a stored row
(`Hub.Iam.Gate.ScopeRow.ancestors`). A move is one transaction that replaces,
in the row of the moved scope and of every scope beneath it, the part of the
closure above the moved scope by the new parent's closure. Nothing else is
written. `move` is that rewrite.

A move is allowed when

* the scope is a project, a registry, or a cache, and the new parent is an
  organization or a project;
* the new parent is not the scope itself or anything beneath it;
* both lie in the same organization.

## Design decisions

**The closure is rewritten in the same transaction as the parent.** The gate
decides from one snapshot (`Hub.Iam.Gate`), so with an atomic rewrite every
request sees either the whole old ancestry or the whole new one. A move that
updates the moved scope's row and leaves its descendants to a later sweep
exposes states in which a registry still inherits from a project its parent
has left (`lazy_move_keeps_old_grant`).

**A grant on the old parent stops at the commit, not at the next refresh.**
After the move no closure in the moved subtree names an old ancestor that the
new parent does not also have (`old_ancestor_dropped`), so no admission can
rest on a grant there (`grant_on_old_ancestor_stops`). Before the commit the
grant applies in full; there is no intermediate state.

**Moves stay inside one organization.** A scope's organization decides whose
soft delete silences it and whose purge removes it. Moving a subtree to
another organization would have to move its credentials, quota, and retention
state in the same step; that is a transfer, not a move, and is not specified
here. The same-organization rule is also what keeps a purge from leaving a
row whose parent is gone.

**The closure table is never trusted on its own.** `Closed` is the shape every
reachable table has: each row's closure is its own scope followed by its
parent's closure, and no closure repeats a scope. An implementation that also
stores a parent pointer should check a loaded closure against it and deny the
request when they disagree.

## What backs each guard

The move updates the moved scope's row, comparing its closure with the one
read, and locks the new parent's row before reading its closure. Every
statement that creates a scope beneath a parent, or moves one, locks that
parent's row first, so a concurrent move of the new parent into the moved
subtree (which would form a cycle) conflicts on a row both transactions lock.

## Theorems

* `rowOf_iff`: with unique keys, a lookup finds exactly the row with that
  scope.
* `Closed.initial`, `Closed.step`, `Closed.move`, `Closed.reach`: every
  reachable scope table is closed.
* `Closed.head`, `Closed.split`: a closure starts with its own scope, and
  every tail of it is the closure of the scope the tail starts with.
* `mayMove_iff`: what an allowed move has checked.
* `rowOf_move`, `move_fields`: a move rewrites closures and nothing else.
* `moved_outside`: a row whose closure does not contain the moved scope is
  unchanged.
* `closure_after_move`: a closure that contained the moved scope becomes the
  part beneath it, the scope, and the new parent's closure.
* `no_mixed_ancestry`: after a move every scope in a closure of the moved
  subtree is inside that subtree or in the new parent's closure.
* `old_ancestor_dropped`: an old ancestor that the new parent does not have
  is in no closure of the moved subtree.
* `context_after_move`: the context the gate loads after a move is the
  rewritten closure.
* `grant_on_old_ancestor_stops`: after a move no request on the moved subtree
  is admitted on a grant held at a dropped ancestor.
* `gate_outside_unchanged`: a request on a target outside the moved subtree is
  decided as before.
* `moved_scope_can_return`: a moved scope can be moved back under its old
  parent.
* `move_takes_effect_at_commit`: in one run, a grant on the old parent admits
  before the move and is refused after it, and a grant on the new parent is
  refused before and admits after.
* `stale_context_admits_on_old_ancestry`: a gate that reads the closure before
  a move and the memberships after it admits a request no single state
  authorizes.
* `lazy_move_keeps_old_grant`: rewriting only the moved scope's own row leaves
  a descendant that still inherits from the old parent.
* `check_iff`: the executable check decides whether a move is allowed.
* `rowOf_mem`, `rowOf_none`: a looked-up row is in the table, and a missing
  one has no row with that scope.
* `Closed.ancestor_row`, `Closed.of_scopes`, `Closed.add`, `Closed.gateStep`:
  every ancestor has a row; closedness depends only on the scope table; adding
  a scope and every step of the gate's machine keep it.
* `move_lastToken`: a move leaves the credential high-water mark unchanged.
* `takeWhile_holds`: every element of a prefix taken while a test holds passes
  the test.
-/

namespace Hub.Iam.Reparent

open Hub.Iam.Gate

/-! ## The move -/

/-- A row after `scope` is moved under a parent whose closure is `above`: a
closure that contains the moved scope keeps what precedes it and continues
with the new parent's closure. Other rows are unchanged. -/
def moved (scope : Scope) (above : List Scope) (row : ScopeRow) : ScopeRow :=
  if scope ∈ row.ancestors then
    { row with
      ancestors := row.ancestors.takeWhile (fun a => decide (a ≠ scope)) ++ scope :: above }
  else row

/-- The state after `scope` is moved under `parent`. -/
def move (s : State) (scope parent : Scope) : State :=
  match rowOf s parent with
  | some parentRow => { s with scopes := s.scopes.map (moved scope parentRow.ancestors) }
  | none => s

/-- Whether a scope of this kind can be moved: a project, a registry, or a
cache. -/
def movable : Scope → Bool
  | .resource .project _ | .resource .registry _ | .resource .cache _ => true
  | _ => false

/-- Whether a scope of this kind can hold other scopes: an organization or a
project. -/
def container : Scope → Bool
  | .resource .org _ | .resource .project _ => true
  | _ => false

/-- Whether `scope` may be moved under `parent`. -/
def mayMove (s : State) (scope parent : Scope) : Bool :=
  match rowOf s scope, rowOf s parent with
  | some row, some parentRow =>
    movable scope && container parent && !parentRow.ancestors.contains scope &&
      decide (parentRow.org = row.org)
  | _, _ => false

/-- An allowed move names two rows that exist, a movable scope, a parent that
can hold it and is not beneath it, in one organization. -/
theorem mayMove_iff {s : State} {scope parent : Scope} :
    mayMove s scope parent = true ↔
      ∃ row parentRow, rowOf s scope = some row ∧ rowOf s parent = some parentRow ∧
        movable scope = true ∧ container parent = true ∧ scope ∉ parentRow.ancestors ∧
        parentRow.org = row.org := by
  unfold mayMove
  cases rowOf s scope with
  | none => simp
  | some row =>
    cases rowOf s parent with
    | none => simp
    | some parentRow => simp [and_assoc]

/-- Why a move is refused. -/
inductive Refusal where
  /-- The scope or the new parent does not exist. -/
  | noSuchScope
  /-- The scope is the instance or an organization, or the new parent cannot
  hold scopes. -/
  | wrongKind
  /-- The new parent is the scope itself or lies beneath it. -/
  | intoOwnSubtree
  /-- The new parent belongs to another organization. -/
  | otherOrganization
  deriving DecidableEq, Repr

/-- Decides a move, naming a reason when it refuses. -/
def check (s : State) (scope parent : Scope) : Except Refusal Unit :=
  if mayMove s scope parent then .ok ()
  else
    match rowOf s scope, rowOf s parent with
    | some _, some parentRow =>
      .error (firstFailure .otherOrganization
        [(movable scope && container parent, .wrongKind),
         (!parentRow.ancestors.contains scope, .intoOwnSubtree)])
    | _, _ => .error .noSuchScope

/-- The check accepts exactly the allowed moves. -/
theorem check_iff {s : State} {scope parent : Scope} :
    check s scope parent = .ok () ↔ mayMove s scope parent = true := by
  unfold check
  split
  · simp [*]
  · next refused =>
    split <;> simp [refused]

/-- One step of the scope table: a step of the gate's state, or a move. -/
def Step (tm : Timing) (s t : State) : Prop :=
  Gate.Step tm s t ∨ ∃ scope parent, mayMove s scope parent = true ∧ t = move s scope parent

/-! ## Lookups -/

/-- A row that a lookup finds is in the table and has the scope looked up. -/
theorem rowOf_mem {s : State} {scope : Scope} {row : ScopeRow} (found : rowOf s scope = some row) :
    row ∈ s.scopes ∧ row.scope = scope :=
  ⟨List.mem_of_find?_eq_some found, by simpa using List.find?_some found⟩

/-- Rows are keyed by scope: no two rows have the same scope. -/
def Keyed (s : State) : Prop :=
  ∀ a ∈ s.scopes, ∀ b ∈ s.scopes, a.scope = b.scope → a = b

/-- With unique keys, a lookup finds exactly the row with that scope. -/
theorem rowOf_iff {s : State} (keyed : Keyed s) {scope : Scope} {row : ScopeRow} :
    rowOf s scope = some row ↔ row ∈ s.scopes ∧ row.scope = scope := by
  refine ⟨rowOf_mem, fun ⟨mem, named⟩ => ?_⟩
  cases found : rowOf s scope with
  | none =>
    have none := List.find?_eq_none.mp found row mem
    simp [named] at none
  | some other =>
    have ⟨otherMem, otherNamed⟩ := rowOf_mem found
    rw [keyed other otherMem row mem (otherNamed.trans named.symm)]

/-- A lookup that finds nothing means no row has the scope. -/
theorem rowOf_none {s : State} {scope : Scope} (absent : rowOf s scope = none) :
    ∀ row ∈ s.scopes, row.scope ≠ scope := by
  intro row mem named
  have none := List.find?_eq_none.mp absent row mem
  simp [named] at none

/-! ## The shape of a scope table -/

/-- What every reachable scope table satisfies. -/
structure Closed (s : State) : Prop where
  /-- No two rows have the same scope. -/
  keyed : Keyed s
  /-- The instance has a row. -/
  hasRoot : ∃ row ∈ s.scopes, row.scope = .instance
  /-- The instance's closure is itself alone, and it is in no organization. -/
  root : ∀ row ∈ s.scopes, row.scope = .instance → row.ancestors = [.instance] ∧ row.org = none
  /-- Every other row's closure is its own scope followed by the closure of
  another row, its parent, which is the instance or in the same
  organization. -/
  linked : ∀ row ∈ s.scopes, row.scope ≠ .instance →
    ∃ parentRow ∈ s.scopes, row.ancestors = row.scope :: parentRow.ancestors ∧
      (parentRow.scope = .instance ∨ parentRow.org = row.org)
  /-- No closure names a scope twice. -/
  distinct : ∀ row ∈ s.scopes, row.ancestors.Nodup

/-- A closure starts with its own scope. -/
theorem Closed.head {s : State} (closed : Closed s) {row : ScopeRow} (mem : row ∈ s.scopes) :
    ∃ rest, row.ancestors = row.scope :: rest := by
  by_cases top : row.scope = .instance
  · exact ⟨[], by rw [(closed.root row mem top).1, top]⟩
  · obtain ⟨parentRow, _, shape, _⟩ := closed.linked row mem top
    exact ⟨parentRow.ancestors, shape⟩

/-- Every tail of a closure is the closure of the scope the tail starts with:
the stored closures agree with one another all the way up. -/
theorem Closed.split {s : State} (closed : Closed s) {row : ScopeRow} (mem : row ∈ s.scopes)
    {before after : List Scope} {scope : Scope} (shape : row.ancestors = before ++ scope :: after) :
    ∃ scopeRow ∈ s.scopes, scopeRow.scope = scope ∧ scopeRow.ancestors = scope :: after := by
  induction before generalizing row with
  | nil =>
    obtain ⟨rest, starts⟩ := closed.head mem
    rw [starts] at shape
    simp only [List.nil_append, List.cons.injEq] at shape
    exact ⟨row, mem, shape.1, by rw [starts, shape.1, shape.2]⟩
  | cons first more ih =>
    by_cases top : row.scope = .instance
    · rw [(closed.root row mem top).1] at shape
      simp only [List.cons_append, List.cons.injEq] at shape
      have empty := shape.2
      simp at empty
    · obtain ⟨parentRow, parentMem, linked, _⟩ := closed.linked row mem top
      rw [linked] at shape
      simp only [List.cons_append, List.cons.injEq] at shape
      exact ih parentMem shape.2

/-- Every scope in a closure has a row, and its closure is the tail of the
closure it was found in. -/
theorem Closed.ancestor_row {s : State} (closed : Closed s) {row : ScopeRow} (mem : row ∈ s.scopes)
    {scope : Scope} (within : scope ∈ row.ancestors) :
    ∃ scopeRow ∈ s.scopes, scopeRow.scope = scope ∧
      ∃ before, row.ancestors = before ++ scopeRow.ancestors := by
  obtain ⟨before, after, shape⟩ := List.append_of_mem within
  obtain ⟨scopeRow, scopeMem, named, tail⟩ := closed.split mem shape
  exact ⟨scopeRow, scopeMem, named, before, by rw [shape, tail]⟩

/-- Whether a table is closed depends only on its scope rows. -/
theorem Closed.of_scopes {s t : State} (closed : Closed s) (same : t.scopes = s.scopes) :
    Closed t := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · unfold Keyed
    rw [same]
    exact closed.keyed
  · rw [same]
    exact closed.hasRoot
  · rw [same]
    exact closed.root
  · rw [same]
    exact closed.linked
  · rw [same]
    exact closed.distinct

/-- A new instance's table is closed. -/
theorem Closed.initial : Closed State.initial := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro a ha b hb _
    simp only [State.initial, List.mem_singleton] at ha hb
    rw [ha, hb]
  · exact ⟨⟨.instance, [.instance], none⟩, by simp [State.initial], rfl⟩
  · intro row mem _
    simp only [State.initial, List.mem_singleton] at mem
    rw [mem]
    exact ⟨rfl, rfl⟩
  · intro row mem other
    simp only [State.initial, List.mem_singleton] at mem
    rw [mem] at other
    exact absurd rfl other
  · intro row mem
    simp only [State.initial, List.mem_singleton] at mem
    rw [mem]
    simp

/-- Adding a row for a scope that has none, hung beneath an existing row,
keeps the table closed. -/
theorem Closed.add {s : State} (closed : Closed s) {scope : Scope} {parentRow : ScopeRow}
    {org : Option Nat} (fresh : rowOf s scope = none) (parentMem : parentRow ∈ s.scopes)
    (same : parentRow.scope = .instance ∨ parentRow.org = org) :
    Closed { s with scopes := s.scopes ++ [⟨scope, scope :: parentRow.ancestors, org⟩] } := by
  have unused := rowOf_none fresh
  have notRoot : scope ≠ .instance := by
    obtain ⟨rootRow, rootMem, named⟩ := closed.hasRoot
    exact fun top => unused rootRow rootMem (named.trans top.symm)
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro a ha b hb named
    simp only [List.mem_append, List.mem_singleton] at ha hb
    rcases ha with ha | rfl <;> rcases hb with hb | rfl
    · exact closed.keyed a ha b hb named
    · exact absurd named (unused a ha)
    · exact absurd named.symm (unused b hb)
    · rfl
  · obtain ⟨rootRow, rootMem, named⟩ := closed.hasRoot
    exact ⟨rootRow, List.mem_append_left _ rootMem, named⟩
  · intro row mem top
    simp only [List.mem_append, List.mem_singleton] at mem
    rcases mem with old | rfl
    · exact closed.root row old top
    · exact absurd top notRoot
  · intro row mem other
    simp only [List.mem_append, List.mem_singleton] at mem
    rcases mem with old | rfl
    · obtain ⟨above, aboveMem, shape, org⟩ := closed.linked row old other
      exact ⟨above, List.mem_append_left _ aboveMem, shape, org⟩
    · exact ⟨parentRow, List.mem_append_left _ parentMem, rfl, same⟩
  · intro row mem
    simp only [List.mem_append, List.mem_singleton] at mem
    rcases mem with old | rfl
    · exact closed.distinct row old
    · refine List.nodup_cons.mpr ⟨fun within => ?_, closed.distinct parentRow parentMem⟩
      obtain ⟨scopeRow, scopeMem, named, _⟩ := closed.ancestor_row parentMem within
      exact unused scopeRow scopeMem named

/-- Every step of the gate's state keeps the scope table closed. -/
theorem Closed.gateStep {tm : Timing} {s t : State} (closed : Closed s) (step : Gate.Step tm s t) :
    Closed t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | createOrg org scope =>
    obtain ⟨rootRow, rootMem, named⟩ := closed.hasRoot
    have shape := (closed.root rootRow rootMem named).1
    have added := closed.add (org := some org) allowed.2 rootMem (.inl named)
    rw [shape] at added
    exact added.of_scopes rfl
  | addScope scope parent =>
    cases found : rowOf s parent with
    | none => simp [Gate.Allowed, found] at allowed
    | some parentRow =>
      have added := closed.add (org := parentRow.org) allowed.1 (rowOf_mem found).1 (.inr rfl)
      simp only [Gate.apply, found]
      exact added.of_scopes rfl
  | purgeOrg org clock =>
    refine ⟨?_, ?_, ?_, ?_, ?_⟩
    · intro a ha b hb named
      exact closed.keyed a (List.mem_filter.mp ha).1 b (List.mem_filter.mp hb).1 named
    · obtain ⟨rootRow, rootMem, named⟩ := closed.hasRoot
      refine ⟨rootRow, List.mem_filter.mpr ⟨rootMem, ?_⟩, named⟩
      simp [(closed.root rootRow rootMem named).2]
    · intro row mem top
      exact closed.root row (List.mem_filter.mp mem).1 top
    · intro row mem other
      have ⟨old, kept⟩ := List.mem_filter.mp mem
      obtain ⟨above, aboveMem, shape, same⟩ := closed.linked row old other
      refine ⟨above, List.mem_filter.mpr ⟨aboveMem, ?_⟩, shape, same⟩
      rcases same with top | same
      · simp [(closed.root above aboveMem top).2]
      · rw [same]
        exact kept
    · intro row mem
      exact closed.distinct row (List.mem_filter.mp mem).1
  | createPrincipal id => exact closed.of_scopes rfl
  | deletePrincipal id => exact closed.of_scopes rfl
  | grant principal scope role => exact closed.of_scopes rfl
  | revoke principal scope => exact closed.of_scopes rfl
  | issueToken id owner scope perms => exact closed.of_scopes rfl
  | revokeToken id => exact closed.of_scopes rfl
  | pruneToken id => exact closed.of_scopes rfl
  | softDeleteOrg org clock => exact closed.of_scopes rfl
  | restoreOrg org => exact closed.of_scopes rfl

/-! ## What a move rewrites -/

/-- A move keeps every row's scope. -/
@[simp] theorem moved_scope (scope : Scope) (above : List Scope) (row : ScopeRow) :
    (moved scope above row).scope = row.scope := by
  unfold moved
  split <;> rfl

/-- A move keeps every row's organization. -/
@[simp] theorem moved_org (scope : Scope) (above : List Scope) (row : ScopeRow) :
    (moved scope above row).org = row.org := by
  unfold moved
  split <;> rfl

/-- A row whose closure does not contain the moved scope is unchanged. -/
theorem moved_outside {scope : Scope} {above : List Scope} {row : ScopeRow}
    (outside : scope ∉ row.ancestors) : moved scope above row = row := by
  simp [moved, outside]

/-- A move changes the scope rows and nothing else. -/
theorem move_fields (s : State) (scope parent : Scope) :
    (move s scope parent).principals = s.principals ∧ (move s scope parent).minted = s.minted ∧
      (move s scope parent).memberships = s.memberships ∧ (move s scope parent).tokens = s.tokens ∧
      (move s scope parent).orgs = s.orgs := by
  unfold move
  split <;> exact ⟨rfl, rfl, rfl, rfl, rfl⟩

/-- A move leaves the credential high-water mark unchanged. -/
theorem move_lastToken (s : State) (scope parent : Scope) :
    (move s scope parent).lastToken = s.lastToken := by
  unfold move
  split <;> rfl

/-- After a move, the row of a scope is its old row rewritten. -/
theorem rowOf_move {s : State} {scope parent : Scope} {parentRow : ScopeRow}
    (found : rowOf s parent = some parentRow) (target : Scope) :
    rowOf (move s scope parent) target =
      (rowOf s target).map (moved scope parentRow.ancestors) := by
  have same : ((fun row : ScopeRow => decide (row.scope = target)) ∘
      moved scope parentRow.ancestors) = fun row => decide (row.scope = target) := by
    funext row
    simp
  unfold move
  rw [found]
  simp only [rowOf, List.find?_map, same]

/-- Everything in the part of a list taken while a test holds passes the
test. -/
theorem takeWhile_holds {test : Scope → Bool} {scopes : List Scope} {scope : Scope}
    (taken : scope ∈ scopes.takeWhile test) : test scope = true := by
  induction scopes with
  | nil => simp at taken
  | cons first rest ih =>
    simp only [List.takeWhile_cons] at taken
    split at taken
    · next passes =>
      rcases List.mem_cons.mp taken with same | later
      · rw [same]
        exact passes
      · exact ih later
    · simp at taken

/-- A closure that contained the moved scope becomes the part that preceded
it, the scope, and the new parent's closure; and everything in the preceding
part is beneath the moved scope. -/
theorem closure_after_move {s : State} (closed : Closed s) {scope : Scope} {above : List Scope}
    {row : ScopeRow} (mem : row ∈ s.scopes) (inside : scope ∈ row.ancestors) :
    ∃ beneath, (moved scope above row).ancestors = beneath ++ scope :: above ∧
      ∀ lower ∈ beneath, lower ≠ scope ∧
        ∃ lowerRow ∈ s.scopes, lowerRow.scope = lower ∧ scope ∈ lowerRow.ancestors := by
  refine ⟨row.ancestors.takeWhile fun a => decide (a ≠ scope), by simp [moved, inside], ?_⟩
  intro lower early
  have differs : lower ≠ scope := by simpa using takeWhile_holds early
  refine ⟨differs, ?_⟩
  obtain ⟨before, after, shape⟩ := List.append_of_mem early
  have whole : row.ancestors =
      before ++ lower :: (after ++ row.ancestors.dropWhile fun a => decide (a ≠ scope)) := by
    conv => lhs; rw [← List.takeWhile_append_dropWhile (p := fun a => decide (a ≠ scope))
      (l := row.ancestors), shape]
    simp
  obtain ⟨lowerRow, lowerMem, named, tail⟩ := closed.split mem whole
  refine ⟨lowerRow, lowerMem, named, ?_⟩
  have late : scope ∈ row.ancestors.dropWhile fun a => decide (a ≠ scope) := by
    have split := inside
    rw [← List.takeWhile_append_dropWhile (p := fun a => decide (a ≠ scope))
      (l := row.ancestors)] at split
    rcases List.mem_append.mp split with front | back
    · have := takeWhile_holds front
      simp at this
    · exact back
  rw [tail]
  exact List.mem_cons_of_mem _ (List.mem_append_right _ late)

/-- An allowed move keeps the table closed. -/
theorem Closed.move {s : State} (closed : Closed s) {scope parent : Scope}
    (allowed : mayMove s scope parent = true) : Closed (move s scope parent) := by
  obtain ⟨row, parentRow, found, parentFound, kind, _, apart, sameOrg⟩ := mayMove_iff.mp allowed
  have ⟨rowMem, rowNamed⟩ := rowOf_mem found
  have ⟨parentMem, _⟩ := rowOf_mem parentFound
  have notRoot : scope ≠ .instance := by
    intro top
    simp [top, movable] at kind
  have parentKept : moved scope parentRow.ancestors parentRow = parentRow := moved_outside apart
  simp only [Reparent.move, parentFound]
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro a ha b hb named
    simp only [List.mem_map] at ha hb
    obtain ⟨a, ha, rfl⟩ := ha
    obtain ⟨b, hb, rfl⟩ := hb
    simp only [moved_scope] at named
    rw [closed.keyed a ha b hb named]
  · obtain ⟨rootRow, rootMem, named⟩ := closed.hasRoot
    exact ⟨_, List.mem_map.mpr ⟨rootRow, rootMem, rfl⟩, by simpa using named⟩
  · intro changed mem top
    simp only [List.mem_map] at mem
    obtain ⟨old, oldMem, rfl⟩ := mem
    simp only [moved_scope] at top
    have ⟨shape, org⟩ := closed.root old oldMem top
    have outside : scope ∉ old.ancestors := by simp [shape, notRoot]
    rw [moved_outside outside]
    exact ⟨shape, org⟩
  · intro changed mem other
    simp only [List.mem_map] at mem
    obtain ⟨old, oldMem, rfl⟩ := mem
    simp only [moved_scope] at other
    obtain ⟨above, aboveMem, shape, org⟩ := closed.linked old oldMem other
    by_cases inside : scope ∈ old.ancestors
    · by_cases here : old.scope = scope
      · refine ⟨parentRow, List.mem_map.mpr ⟨parentRow, parentMem, parentKept⟩, ?_, ?_⟩
        · simp [moved, shape, here]
        · have same : old = row := closed.keyed old oldMem row rowMem (here.trans rowNamed.symm)
          simp only [moved_org]
          exact .inr (same ▸ sameOrg)
      · have higher : scope ∈ above.ancestors := by
          rw [shape] at inside
          rcases List.mem_cons.mp inside with same | later
          · exact absurd same.symm here
          · exact later
        refine ⟨moved scope parentRow.ancestors above,
          List.mem_map.mpr ⟨above, aboveMem, rfl⟩, ?_, by simpa using org⟩
        simp [moved, higher, shape, here]
    · have higher : scope ∉ above.ancestors := by
        intro within
        exact inside (by rw [shape]; exact List.mem_cons_of_mem _ within)
      refine ⟨above, List.mem_map.mpr ⟨above, aboveMem, moved_outside higher⟩, ?_, ?_⟩
      · rw [moved_outside inside]
        exact shape
      · simpa using org
  · intro changed mem
    simp only [List.mem_map] at mem
    obtain ⟨old, oldMem, rfl⟩ := mem
    by_cases inside : scope ∈ old.ancestors
    · obtain ⟨beneath, shape, lower⟩ :=
        closure_after_move closed (above := parentRow.ancestors) oldMem inside
      rw [shape]
      have front : beneath.Nodup := by
        have whole := closed.distinct old oldMem
        rw [← List.takeWhile_append_dropWhile (p := fun a => decide (a ≠ scope))
          (l := old.ancestors)] at whole
        have same : beneath = old.ancestors.takeWhile fun a => decide (a ≠ scope) := by
          have := shape
          simp only [moved, inside, ite_true] at this
          exact (List.append_inj_left' this rfl).symm
        rw [same]
        exact (List.nodup_append.mp whole).1
      refine List.nodup_append.mpr ⟨front, ?_, ?_⟩
      · exact List.nodup_cons.mpr ⟨apart, closed.distinct parentRow parentMem⟩
      · intro a early b late same
        subst same
        obtain ⟨differs, lowerRow, lowerMem, named, within⟩ := lower a early
        rcases List.mem_cons.mp late with top | high
        · exact differs top
        · obtain ⟨highRow, highMem, highNamed, before, tail⟩ :=
            closed.ancestor_row parentMem high
          have one : highRow = lowerRow :=
            closed.keyed highRow highMem lowerRow lowerMem (highNamed.trans named.symm)
          apply apart
          rw [tail, one]
          exact List.mem_append_right _ within
    · rw [moved_outside inside]
      exact closed.distinct old oldMem

/-- Every step keeps the scope table closed. -/
theorem Closed.step {tm : Timing} {s t : State} (closed : Closed s) (step : Step tm s t) :
    Closed t := by
  rcases step with gateStep | ⟨scope, parent, allowed, rfl⟩
  · exact closed.gateStep gateStep
  · exact closed.move allowed

/-- Every reachable scope table is closed. -/
theorem Closed.reach {tm : Timing} {s t : State} (closed : Closed s) (run : Star (Step tm) s t) :
    Closed t :=
  Star.invariant (inv := Closed) (step := Step tm) (fun _ _ held step => held.step step) run closed

/-! ## Ancestry changes all at once -/

/-- After a move, every scope in a closure of the moved subtree is the moved
scope, a scope beneath it, or a scope of the new parent's closure. No closure
keeps part of the old ancestry. -/
theorem no_mixed_ancestry {s : State} (closed : Closed s) {scope : Scope} {above : List Scope}
    {row : ScopeRow} (mem : row ∈ s.scopes) (inside : scope ∈ row.ancestors) {named : Scope}
    (within : named ∈ (moved scope above row).ancestors) :
    named = scope ∨ named ∈ above ∨
      ∃ lowerRow ∈ s.scopes, lowerRow.scope = named ∧ scope ∈ lowerRow.ancestors := by
  obtain ⟨beneath, shape, lower⟩ := closure_after_move closed (above := above) mem inside
  rw [shape] at within
  rcases List.mem_append.mp within with early | late
  · exact .inr (.inr (lower named early).2)
  · rcases List.mem_cons.mp late with same | high
    · exact .inl same
    · exact .inr (.inl high)

/-- An old ancestor of the moved scope that the new parent does not also have
is in no closure of the moved subtree after the move. -/
theorem old_ancestor_dropped {s : State} (closed : Closed s) {scope old : Scope}
    {above : List Scope} {scopeRow row : ScopeRow} (scopeMem : scopeRow ∈ s.scopes)
    (scopeNamed : scopeRow.scope = scope) (was : old ∈ scopeRow.ancestors) (differs : old ≠ scope)
    (gone : old ∉ above) (mem : row ∈ s.scopes) (inside : scope ∈ row.ancestors) :
    old ∉ (moved scope above row).ancestors := by
  intro within
  rcases no_mixed_ancestry closed mem inside within with same | high | ⟨lowerRow, lowerMem, named, cyc⟩
  · exact differs same
  · exact gone high
  · obtain ⟨before, after, shape⟩ := List.append_of_mem was
    obtain ⟨oldRow, oldMem, oldNamed, tail⟩ := closed.split scopeMem shape
    have one : oldRow = lowerRow :=
      closed.keyed oldRow oldMem lowerRow lowerMem (oldNamed.trans named.symm)
    rw [← one, tail] at cyc
    obtain ⟨rest, starts⟩ := closed.head scopeMem
    have distinct := closed.distinct scopeRow scopeMem
    rw [scopeNamed] at starts
    cases before with
    | nil =>
      rw [starts] at shape
      simp only [List.nil_append, List.cons.injEq] at shape
      exact differs shape.1.symm
    | cons first more =>
      rw [shape] at distinct starts
      simp only [List.cons_append, List.cons.injEq] at starts
      rw [starts.1] at distinct
      simp only [List.cons_append, List.nodup_cons, List.mem_append] at distinct
      exact distinct.1 (.inr cyc)

/-- The context the gate loads after a move is the target's rewritten
closure: there is no state in which it loads anything else. -/
theorem context_after_move {s : State} {scope parent : Scope} {parentRow : ScopeRow}
    (found : rowOf s parent = some parentRow) {target : Scope} {ctx : Context}
    (loaded : contextOf (move s scope parent) target = some ctx) :
    ∃ row, rowOf s target = some row ∧
      ctx.ancestors = (moved scope parentRow.ancestors row).ancestors := by
  unfold contextOf at loaded
  rw [rowOf_move found] at loaded
  cases old : rowOf s target with
  | none => simp [old] at loaded
  | some row =>
    refine ⟨row, rfl, ?_⟩
    simp only [old, Option.map_some, moved_org] at loaded
    split at loaded
    · cases loaded
      rfl
    · split at loaded
      · cases loaded
        rfl
      · contradiction

/-- After a move, no request on the moved scope or anything beneath it is
admitted on a grant held at an old ancestor that the new parent does not have.
The grant stops applying in the state the move commits. -/
theorem grant_on_old_ancestor_stops {s : State} (closed : Closed s) {scope parent old : Scope}
    {scopeRow parentRow targetRow : ScopeRow}
    (scopeFound : rowOf s scope = some scopeRow) (parentFound : rowOf s parent = some parentRow)
    (was : old ∈ scopeRow.ancestors) (differs : old ≠ scope) (gone : old ∉ parentRow.ancestors)
    {r : Request} (targetFound : rowOf s r.target = some targetRow)
    (inside : scope ∈ targetRow.ancestors) {grant : Grant}
    (admitted : gate (move s scope parent) r = .ok grant) : grant.1 ≠ old := by
  obtain ⟨_, ctx, _, _, _, loaded, _, _, _, justified⟩ := gate_sound admitted
  obtain ⟨row, found, shape⟩ := context_after_move parentFound loaded
  rw [targetFound] at found
  cases found
  have covered := (justification_sound justified).2.1
  rw [shape] at covered
  intro same
  have ⟨scopeMem, scopeNamed⟩ := rowOf_mem scopeFound
  exact old_ancestor_dropped closed scopeMem scopeNamed was differs gone (rowOf_mem targetFound).1
    inside (same ▸ covered)

/-- A request on a target outside the moved subtree is decided exactly as
before the move. -/
theorem gate_outside_unchanged {s : State} {scope parent : Scope} {r : Request}
    {targetRow : ScopeRow} (targetFound : rowOf s r.target = some targetRow)
    (outside : scope ∉ targetRow.ancestors) : gate (move s scope parent) r = gate s r := by
  cases parentFound : rowOf s parent with
  | none => simp [move, parentFound]
  | some parentRow =>
    have ⟨principals, _, memberships, tokens, orgs⟩ := move_fields s scope parent
    have same : contextOf (move s scope parent) r.target = contextOf s r.target := by
      unfold contextOf
      rw [rowOf_move parentFound, targetFound]
      simp only [Option.map_some, moved_outside outside, orgs]
    unfold gate
    simp only [same, tokenOf, grantsOf, principals, memberships, tokens]
    rfl

/-- A moved scope can be moved back under its old parent, provided the old
parent is still a row that can hold it: a move does not trap a scope. -/
theorem moved_scope_can_return {s : State} {scope parent old : Scope}
    (allowed : mayMove s scope parent = true) {scopeRow oldRow : ScopeRow}
    (scopeFound : rowOf s scope = some scopeRow) (oldFound : rowOf s old = some oldRow)
    (holds : container old = true) (apart : scope ∉ oldRow.ancestors)
    (sameOrg : oldRow.org = scopeRow.org) : mayMove (move s scope parent) scope old = true := by
  obtain ⟨_, parentRow, _, parentFound, kind, _, _, _⟩ := mayMove_iff.mp allowed
  refine mayMove_iff.mpr ⟨moved scope parentRow.ancestors scopeRow,
    moved scope parentRow.ancestors oldRow, ?_, ?_, kind, holds, ?_, ?_⟩
  · rw [rowOf_move parentFound, scopeFound]
    rfl
  · rw [rowOf_move parentFound, oldFound]
    rfl
  · rw [moved_outside apart]
    exact apart
  · simpa using sameOrg

/-! ## Scenarios -/

/-- Organization 1. -/
def acme : Scope := .resource .org 1

/-- Two projects of the organization. -/
def alpha : Scope := .resource .project 2

/-- The second project. -/
def beta : Scope := .resource .project 3

/-- A registry, first inside project `alpha`. -/
def packages : Scope := .resource .registry 4

/-- The organization with both projects and the registry under `alpha`.
Principal 7 holds credential 1, which stores the publish permission at the
instance, and is a maintainer of `alpha`. Principal 8 holds credential 2 and
is a maintainer of `beta`. -/
def before : State :=
  [Event.createOrg 1 acme, .addScope alpha acme, .addScope beta acme, .addScope packages alpha,
   .createPrincipal 7, .createPrincipal 8, .issueToken 1 7 .instance [.publish],
   .issueToken 2 8 .instance [.publish], .grant 7 alpha .maintainer,
   .grant 8 beta .maintainer].foldl (Gate.apply Timing.standard) State.initial

/-- The registry has been moved under project `beta`. -/
def after : State := move before packages beta

/-- A publish request on the registry through the given credential. -/
def publishTo (token : Nat) : Request :=
  { token := token, claims := ⟨some .instance, [.publish]⟩, expires := 100, clock := 0,
    permission := .publish, target := packages }

/-- The move takes effect in the state it commits and not before: the
maintainer of the old parent publishes to the registry before the move and is
refused after it; the maintainer of the new parent is refused before and
publishes after. -/
theorem move_takes_effect_at_commit :
    mayMove before packages beta = true ∧
      admits before (publishTo 1) = true ∧ admits after (publishTo 1) = false ∧
      admits before (publishTo 2) = false ∧ admits after (publishTo 2) = true := by
  decide

/-- A gate that reads the target's closure from one state and everything else
from another. -/
def staleContextGate (early late : State) (r : Request) : Bool :=
  match tokenOf late r.token, contextOf early r.target with
  | some token, some ctx =>
    !token.revoked && decide (late.principals token.owner = some token.incarnation) &&
      authorize (grantsOf late token.owner token.incarnation) token.perms r.claims r.permission ctx
  | _, _ => false

/-- After the move, principal 9 is created, given credential 3, and made a
maintainer of the registry's old parent. -/
def regranted : State :=
  [Event.createPrincipal 9, .issueToken 3 9 .instance [.publish],
   .grant 9 alpha .maintainer].foldl (Gate.apply Timing.standard) after

/-- A gate that loads the registry's closure before the move and the caller's
memberships after it admits a principal who was made a maintainer of the old
parent only after the registry had left it. The one-read gate refuses that
request in every state of the run. -/
theorem stale_context_admits_on_old_ancestry :
    staleContextGate before regranted (publishTo 3) = true ∧
      admits before (publishTo 3) = false ∧ admits after (publishTo 3) = false ∧
      admits regranted (publishTo 3) = false := by
  decide

/-- A move that rewrites only the moved scope's own row and leaves its
descendants for later. -/
def lazyMove (s : State) (scope parent : Scope) : State :=
  match rowOf s parent with
  | some parentRow =>
    { s with
      scopes := s.scopes.map fun row =>
        if row.scope = scope then moved scope parentRow.ancestors row else row }
  | none => s

/-- A project nested inside `alpha`, holding a registry of its own. -/
def nested : Scope := .resource .project 5

/-- The registry inside the nested project. -/
def images : Scope := .resource .registry 6

/-- The nested project and its registry exist under `alpha`. -/
def deep : State :=
  [Event.addScope nested alpha, .addScope images nested].foldl (Gate.apply Timing.standard) before

/-- A publish request on the nested registry through credential 1, whose
owner is a maintainer of `alpha`. -/
def publishImages : Request :=
  { token := 1, claims := ⟨some .instance, [.publish]⟩, expires := 100, clock := 0,
    permission := .publish, target := images }

/-- Moving the nested project under `beta` by rewriting only its own row
leaves its registry inheriting from `alpha`: the maintainer of the old parent
still publishes there, although the project itself no longer answers to it.
The specified move refuses both at once. -/
theorem lazy_move_keeps_old_grant :
    admits (lazyMove deep nested beta) publishImages = true ∧
      admits (lazyMove deep nested beta) { publishImages with target := nested } = false ∧
      admits (move deep nested beta) publishImages = false ∧
      admits (move deep nested beta) { publishImages with target := nested } = false := by
  decide

end Hub.Iam.Reparent
