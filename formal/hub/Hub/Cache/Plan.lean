import Hub.Cache.Mark

/-!
# Collection plans

A **plan** is the reviewed, immutable list of objects one collection will
tombstone. This module is the plan and claim rows and the two row functions
of logical collection: when a candidate is still eligible, and what
tombstoning does.

## The plan

A plan records the cache epoch and the head mark generation it was built on,
the candidates, and an expiry. A candidate names an object by hash together
with the row version and the `unreferenced_since` the planner saw.

Creating a plan checks every candidate against the head mark: it is an
active object at that version, the clean head generation does not mark it,
and its unreferenced time plus the grace has passed by the planner's clock.
Soft byte and object caps never widen the candidate set; they only label why
an object that is already past its grace was chosen.

A plan is never edited. Its only change is `applied`, set once.

## Apply re-checks everything

Applying a plan never recomputes a more destructive set and never trusts
what was true when the plan was reviewed. `Candidate.eligible` is evaluated
again inside the apply transaction against the catalog and the head mark as
they are then: the object is still active at the planned version with the
planned unreferenced time, and the head generation still does not mark it.
Any difference rejects the whole apply.

## Collection is top-down

`closedAbove` is the second half of eligibility, checked at plan creation
and again at apply: no active object outside the plan refers to a candidate.
The unreferenced grace is per object, and a freshly uploaded store path has
its whole grace ahead of it while the older paths it refers to may be long
past theirs. Without this rule a collection could delete the dependency of a
path that was uploaded yesterday and is about to be rooted by a release.
With it, a dependency is collectable only together with, or after, everything
that refers to it.

A plan lists its candidates **referrers first**: no later candidate refers
to an earlier one (`referrersFirst`). Deletion jobs are created in that
order, so the job that deletes a dependency can name, as a prerequisite, the
job that deletes each store path referring to it, and that job already
exists. A planner sorts by any rank under which a store path outranks what
it refers to (`Hub.Cache.byRank`).

## A plan also lists orphan archives

An archive that is stored and that no catalogued narinfo names is an
**orphan** (`Hub.Cache.Orphan`, written by inventory). A plan may list
orphans whose grace has passed; applying the plan deletes them through the
same jobs, with the same exact identity, as any other archive.

## Apply is per candidate

`applicable` computes what an apply tombstones: it walks the candidates in
order and keeps one only if no upload is in progress on its keys (`held`)
and every active object that refers to it has itself been kept. A candidate
that is dropped stays active, so whatever it refers to is dropped with it;
the kept set is closed from above by construction (`applicable_closed`), and
the plan row records what was skipped. With no upload in the way the whole
plan is applied (`applicable_all`). An apply therefore never waits for
uploads to stop, and one upload costs only the closure below the path being
uploaded.

## The claim

`Claim` is the row `cache_gc_apply_claims`, unique on `(cache, expected
epoch)`. It is inserted by the apply transaction and is what makes two
applies racing from one epoch have one winner on every database, including
one where the two transactions' statements interleave: the second insert
fails on the unique key before it can write anything.

## Pruning

Plans are kept for audit and pruned after a retention, children first: a
plan row is deleted only when no claim row refers to it, and a claim row
only when no deletion job of its epoch remains. The current code deletes a
plan's objects, actions, and claim without first deleting the rows that
refer to them, which a database with foreign keys refuses.

## Theorems

* `eligible_unmarked`, `eligible_active`: an eligible candidate is an active
  object the mark does not hold.
* `tombstone_hash`, `tombstone_dead`, `tombstone_listed`: tombstoning keeps
  hashes, revives nothing, and tombstones every active row it lists.
* `tombstone_spares`: tombstoning leaves an unlisted active object active.
* `closedAbove_spec`: under the rule, an active object outside the plan
  refers to nothing in it.
* `tombstone_survivor`: an object active after tombstoning was active and
  unlisted before.
* `referrersFirst_iff`: the order test means what it says.
* `applicable_sub`, `applicable_keeps`, `applicable_free`: the applied set
  is made of the candidates, in order, and none of them is held.
* `applicable_closed`: no active object outside the applied set refers to a
  member of it.
* `applicable_all`: with nothing held, a plan that is ordered and closed
  from above is applied whole.
-/

namespace Hub.Cache

/-- One object a plan will tombstone, as the planner saw it. -/
structure Candidate where
  /-- The object's store hash. -/
  hash : Hash
  /-- The row version the planner read. -/
  version : Nat
  /-- The `unreferenced_since` the planner read. -/
  since : Nat
  deriving DecidableEq, Repr

/-- One plan: a row of `cache_gc_plans` with its candidates. -/
structure Plan where
  /-- The plan's identity. -/
  id : Nat
  /-- The cache epoch the plan was built at. -/
  epoch : Nat
  /-- The mark generation the plan was built on. -/
  mark : Nat
  /-- The objects to tombstone, referrers first. -/
  candidates : List Candidate
  /-- The orphan archives to delete. -/
  orphans : List NarId
  /-- When the plan stops being applicable, on the planner's clock. -/
  expires : Nat
  /-- Whether the plan has been applied. -/
  applied : Bool
  /-- The candidates the apply left alone, because an upload was in progress
  on one of their keys or on a store path referring to them. Empty until the
  plan is applied. -/
  skipped : List Hash
  deriving DecidableEq, Repr

/-- One apply claim: a row of `cache_gc_apply_claims`. -/
structure Claim where
  /-- The epoch the apply expected, unique per cache. -/
  epoch : Nat
  /-- The plan applied. -/
  plan : Nat
  deriving DecidableEq, Repr

/-- Whether a candidate is still what the planner saw and still unmarked. -/
def Candidate.eligible (objects : List Obj) (marks : List Hash) (c : Candidate) : Bool :=
  !decide (c.hash ∈ marks) &&
    objects.any fun o =>
      decide (o.hash = c.hash) && o.active && decide (o.version = c.version) &&
        decide (o.unreferencedSince = some c.since)

/-- Whether a candidate's unreferenced grace has passed at a reading. -/
def Candidate.aged (grace now : Nat) (c : Candidate) : Bool :=
  decide (c.since + grace ≤ now)

/-- A catalog row after an apply: an active row whose hash is collected is
tombstoned at the applier's reading, under a new version. -/
def tombstone (hashes : List Hash) (now : Nat) (o : Obj) : Obj :=
  if o.active && decide (o.hash ∈ hashes) then
    { o with tombstoned := some now, version := o.version + 1 }
  else o

/-- Whether a set of collected hashes is closed from above: no active object
outside the set refers to a member. Collection takes an unrooted closure from
the top down, so an object that is past its grace is kept for as long as
something still inside its own grace refers to it. -/
def closedAbove (w : World) (objects : List Obj) (hashes : List Hash) : Bool :=
  objects.all fun o =>
    !o.active || decide (o.hash ∈ hashes) || (w.refsOf o.hash).all fun r => !decide (r ∈ hashes)

/-- Whether a list of store paths is ordered referrers first: no later entry
refers to an earlier one, itself excepted. -/
def referrersFirst (w : World) : List Hash → Bool
  | [] => true
  | h :: rest =>
    (rest.all fun o => decide (h = o) || !decide (h ∈ w.refsOf o)) && referrersFirst w rest

/-- The store paths an apply tombstones, given those already kept: a
candidate is kept when it is not held and every active object that refers to
it is the candidate itself or already kept. -/
def applicable (w : World) (objects : List Obj) (held : Hash → Bool) :
    List Hash → List Hash → List Hash
  | kept, [] => kept
  | kept, h :: rest =>
    if !held h &&
        objects.all fun o =>
          !o.active || decide (o.hash = h) || decide (o.hash ∈ kept) ||
            !decide (h ∈ w.refsOf o.hash)
    then applicable w objects held (kept ++ [h]) rest
    else applicable w objects held kept rest

/-- The first plan with an identity. -/
def findPlan (plans : List Plan) (id : Nat) : Option Plan :=
  plans.find? fun p => decide (p.id = id)

variable {objects : List Obj} {marks : List Hash}

/-- An eligible candidate is not marked. -/
theorem Candidate.eligible_unmarked {c : Candidate} (h : c.eligible objects marks = true) :
    c.hash ∉ marks := by
  simp only [eligible, Bool.and_eq_true, Bool.not_eq_true', decide_eq_false_iff_not] at h
  exact h.1

/-- An eligible candidate is an active object. -/
theorem Candidate.eligible_active {c : Candidate} (h : c.eligible objects marks = true) :
    isActive objects c.hash = true := by
  simp only [eligible, Bool.and_eq_true, List.any_eq_true, decide_eq_true_eq] at h
  obtain ⟨_, o, ho, ⟨⟨hash, act⟩, _⟩, _⟩ := h
  exact isActive_iff.mpr ⟨o, ho, hash, act⟩

/-- Tombstoning keeps the hash. -/
@[simp] theorem tombstone_hash (hashes : List Hash) (now : Nat) (o : Obj) :
    (tombstone hashes now o).hash = o.hash := by
  unfold tombstone; split <;> rfl

/-- Tombstoning revives nothing. -/
theorem tombstone_dead {hashes : List Hash} {now : Nat} {o : Obj} (dead : o.active = false) :
    (tombstone hashes now o).active = false := by
  simp [tombstone, dead]

/-- Tombstoning tombstones every row whose hash it lists. -/
theorem tombstone_listed {hashes : List Hash} {now : Nat} {o : Obj} (listed : o.hash ∈ hashes) :
    (tombstone hashes now o).active = false := by
  cases act : o.active
  · exact tombstone_dead act
  · have : (tombstone hashes now o) = { o with tombstoned := some now, version := o.version + 1 } := by
      simp [tombstone, act, listed]
    rw [this]
    rfl

/-- Tombstoning leaves an active row it does not list exactly as it was. -/
theorem tombstone_spares {hashes : List Hash} {now : Nat} {o : Obj} (unlisted : o.hash ∉ hashes) :
    tombstone hashes now o = o := by
  simp [tombstone, unlisted]

/-- A row active after tombstoning was active before and is not listed. -/
theorem tombstone_survivor {hashes : List Hash} {now : Nat} {o : Obj}
    (act : (tombstone hashes now o).active = true) : o.active = true ∧ o.hash ∉ hashes := by
  by_cases listed : o.hash ∈ hashes
  · rw [tombstone_listed listed] at act
    cases act
  · rw [tombstone_spares listed] at act
    exact ⟨act, listed⟩

/-- Under the top-down rule, an active object outside the plan refers to
nothing in it. -/
theorem closedAbove_spec {w : World} {hashes : List Hash}
    (closed : closedAbove w objects hashes = true) {o : Obj} (ho : o ∈ objects)
    (act : o.active = true) (outside : o.hash ∉ hashes) {r : Hash} (ref : r ∈ w.refsOf o.hash) :
    r ∉ hashes := by
  simp only [closedAbove, List.all_eq_true, Bool.or_eq_true, Bool.not_eq_true',
    decide_eq_true_eq, decide_eq_false_iff_not] at closed
  rcases closed o ho with (dead | listed) | clear
  · rw [dead] at act
    cases act
  · exact absurd listed outside
  · exact clear r ref

/-- The order test holds exactly when no later entry refers to an earlier
one other than itself. -/
theorem referrersFirst_iff {w : World} {hashes : List Hash} :
    referrersFirst w hashes = true ↔ hashes.Pairwise fun a b => a = b ∨ a ∉ w.refsOf b := by
  induction hashes with
  | nil => simp [referrersFirst]
  | cons h rest ih =>
    simp only [referrersFirst, Bool.and_eq_true, List.all_eq_true, Bool.or_eq_true,
      decide_eq_true_eq, Bool.not_eq_true', decide_eq_false_iff_not, List.pairwise_cons, ih]

variable {w : World} {held : Hash → Bool}

/-- Everything applied was already kept or is a candidate. -/
theorem applicable_sub {h : Hash} :
    ∀ {hashes kept : List Hash}, h ∈ applicable w objects held kept hashes → h ∈ kept ∨ h ∈ hashes
  | [], _, mem => .inl mem
  | x :: rest, kept, mem => by
    simp only [applicable] at mem
    split at mem
    · rcases applicable_sub mem with old | later
      · rcases List.mem_append.mp old with was | new
        · exact .inl was
        · exact .inr (List.mem_cons.mpr (.inl (List.mem_singleton.mp new)))
      · exact .inr (List.mem_cons_of_mem _ later)
    · rcases applicable_sub mem with old | later
      · exact .inl old
      · exact .inr (List.mem_cons_of_mem _ later)

/-- What was kept stays kept. -/
theorem applicable_keeps {h : Hash} :
    ∀ {hashes kept : List Hash}, h ∈ kept → h ∈ applicable w objects held kept hashes
  | [], _, mem => mem
  | x :: rest, kept, mem => by
    simp only [applicable]
    split
    · exact applicable_keeps (List.mem_append.mpr (.inl mem))
    · exact applicable_keeps mem

/-- Nothing held is added. -/
theorem applicable_free {h : Hash} :
    ∀ {hashes kept : List Hash}, h ∈ applicable w objects held kept hashes →
      h ∈ kept ∨ held h = false
  | [], _, mem => .inl mem
  | x :: rest, kept, mem => by
    simp only [applicable] at mem
    split at mem
    · next ok =>
      rcases applicable_free mem with old | free
      · rcases List.mem_append.mp old with was | new
        · exact .inl was
        · simp only [Bool.and_eq_true, Bool.not_eq_true'] at ok
          exact .inr (List.mem_singleton.mp new ▸ ok.1)
      · exact .inr free
    · exact applicable_free mem

/-- **The applied set is closed from above.** If no active object outside
the kept set refers to a member of it, the same is true of what an apply
adds: a candidate is added only when every active object referring to it is
already inside. -/
theorem applicable_closed :
    ∀ {hashes kept : List Hash},
      (∀ o ∈ objects, o.active = true → o.hash ∉ kept → ∀ r ∈ w.refsOf o.hash, r ∉ kept) →
      ∀ o ∈ objects, o.active = true → o.hash ∉ applicable w objects held kept hashes →
        ∀ r ∈ w.refsOf o.hash, r ∉ applicable w objects held kept hashes
  | [], _, closed => closed
  | x :: rest, kept, closed => by
    simp only [applicable]
    split
    · next ok =>
      refine applicable_closed fun o ho act outside r ref inside => ?_
      simp only [List.mem_append, List.mem_singleton, not_or] at outside
      rcases List.mem_append.mp inside with was | new
      · exact closed o ho act outside.1 r ref was
      · have isX : r = x := List.mem_singleton.mp new
        simp only [Bool.and_eq_true, List.all_eq_true, Bool.or_eq_true, Bool.not_eq_true',
          decide_eq_true_eq, decide_eq_false_iff_not] at ok
        rcases ok.2 o ho with ((dead | same) | member) | clear
        · rw [dead] at act
          cases act
        · exact outside.2 same
        · exact outside.1 member
        · exact clear (isX ▸ ref)
    · exact applicable_closed closed

/-- **With no upload in the way, the whole plan is applied.** If nothing is
held, the candidates are ordered referrers first, and no active object
outside them refers to one, every candidate is kept, in order. -/
theorem applicable_all :
    ∀ {hashes kept : List Hash}, (∀ h ∈ hashes, held h = false) →
      ((kept ++ hashes).Pairwise fun a b => a = b ∨ a ∉ w.refsOf b) →
      closedAbove w objects (kept ++ hashes) = true →
      applicable w objects held kept hashes = kept ++ hashes
  | [], kept, _, _, _ => by simp [applicable]
  | x :: rest, kept, free, ordered, closed => by
    have pass : (!held x &&
        objects.all fun o =>
          !o.active || decide (o.hash = x) || decide (o.hash ∈ kept) ||
            !decide (x ∈ w.refsOf o.hash)) = true := by
      simp only [Bool.and_eq_true, Bool.not_eq_true', List.all_eq_true, Bool.or_eq_true,
        decide_eq_true_eq, decide_eq_false_iff_not]
      refine ⟨free x List.mem_cons_self, fun o ho => ?_⟩
      cases act : o.active
      · exact .inl (.inl (.inl rfl))
      · by_cases inside : o.hash ∈ kept ++ x :: rest
        · rcases List.mem_append.mp inside with was | later
          · exact .inl (.inr was)
          · rcases List.mem_cons.mp later with same | after
            · exact .inl (.inl (.inr same))
            · have split := (List.pairwise_append.mp ordered).2.1
              rcases (List.pairwise_cons.mp split).1 o.hash after with same | clear
              · exact .inl (.inl (.inr same.symm))
              · exact .inr clear
        · exact .inr fun ref =>
            closedAbove_spec closed ho act inside ref
              (List.mem_append.mpr (.inr List.mem_cons_self))
    simp only [applicable, pass, ite_true]
    rw [applicable_all (kept := kept ++ [x]) (fun h hh => free h (List.mem_cons_of_mem _ hh))
      (by simpa using ordered) (by simpa using closed)]
    simp

end Hub.Cache
