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
  /-- The objects to tombstone. -/
  candidates : List Candidate
  /-- When the plan stops being applicable, on the planner's clock. -/
  expires : Nat
  /-- Whether the plan has been applied. -/
  applied : Bool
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

end Hub.Cache
