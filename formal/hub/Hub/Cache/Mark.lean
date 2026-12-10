import Hub.Cache.Objects

/-!
# Mark generations

Collection never joins a live root query against a catalog that is changing
underneath it. It builds an immutable **mark generation**: the exact roots
read at one cutoff, and the set of objects those roots keep alive. This
module is the generation rows, the validation a generation must pass to
become the head, and what the head does to `unreferenced_since`.

## Building and completing

* **Begin** records the cache epoch, the cutoff (the beginning collector's
  clock reading, against which lease windows and graces are evaluated), and
  the roots active at that cutoff, in one transaction. The generation is
  unreachable while it is building.
* **Complete** presents the marked set and the coverage errors, and commits
  only if the epoch is still the one begin recorded and `markValid` holds:
  every root is marked or reported, every marked hash is an active object,
  every reference of a marked object is marked or reported, and everything
  reported really is not an active object. The epoch comparison is the whole
  of the race argument: no root or catalog change committed between begin
  and complete, so the roots recorded are the roots now.
* **Fail** discards a building generation. The head does not move.

Any number of generations may be building at once. A marker that crashes
leaves a row that blocks nothing and is discarded later.

`valid_contains_reach` is why validation is enough: a valid marked set
contains everything the roots keep alive, whoever computed it and however.

## Coverage errors

A root or a reference that is not an active object has an unknown closure. A
generation with such an error may complete, so the operator can see what is
kept and why, but it is not *clean*: it updates no `unreferenced_since`, no
plan may be built on it, and no apply may use it.

## Unreferenced time

When a clean generation completes, `stamp` is applied to every catalog row:
an active object the generation marks has `unreferenced_since` cleared; an
active object it does not mark gets the generation's cutoff, unless it
already has a time, which is kept. The clock that later compares that time
with the unreferenced grace is the planner's.

## Theorems

* `valid_contains_reach`: a valid marked set contains every object the roots
  keep alive.
* `valid_marks_active`: every marked hash is an active object.
* `stamp_hash`, `stamp_active`, `stamp_tombstoned`, `isActive_stamp`:
  stamping changes neither which objects exist nor which are active.
* `stamp_marked`, `stamp_unmarked_kept`, `stamp_unmarked_set`: marked objects
  lose their unreferenced time; unmarked ones keep the first.
* `markValid_congr`: validity depends only on which hashes are active.
-/

namespace Hub.Cache

/-- A mark generation being built: a row of `cache_gc_generations` in state
`building` with its recorded roots. -/
structure MarkGen where
  /-- The generation's identity. -/
  id : Nat
  /-- The cache epoch begin read. -/
  epoch : Nat
  /-- The cutoff: the beginning collector's clock reading. -/
  cutoff : Nat
  /-- The roots active at the cutoff when the generation began. -/
  roots : List Hash
  deriving DecidableEq, Repr

/-- The head mark generation: complete and immutable. -/
structure Mark where
  /-- The generation's identity. -/
  id : Nat
  /-- The cache epoch it was built and completed at. -/
  epoch : Nat
  /-- Its cutoff. -/
  cutoff : Nat
  /-- The marked store hashes. -/
  marks : List Hash
  /-- The coverage errors: roots and references that are not active
  objects. -/
  errors : List Hash
  deriving DecidableEq, Repr

/-- Whether a generation has no coverage error. -/
def Mark.clean (m : Mark) : Bool := m.errors.isEmpty

/-- Whether a marked set and error list are acceptable for a set of roots
over a catalog. -/
def markValid (w : World) (objects : List Obj) (roots marks errors : List Hash) : Bool :=
  (roots.all fun r => decide (r ∈ marks) || decide (r ∈ errors)) &&
    (marks.all fun h =>
      isActive objects h &&
        (w.refsOf h).all fun r => decide (r ∈ marks) || decide (r ∈ errors)) &&
    errors.all fun e => !isActive objects e

/-- A catalog row after a clean generation with this cutoff and marked set
becomes the head. -/
def stamp (cutoff : Nat) (marks : List Hash) (o : Obj) : Obj :=
  if o.active then
    if o.hash ∈ marks then { o with unreferencedSince := none }
    else
      match o.unreferencedSince with
      | some _ => o
      | none => { o with unreferencedSince := some cutoff, version := o.version + 1 }
  else o

variable {w : World} {objects : List Obj} {roots marks errors : List Hash}

/-- **A valid marked set contains everything the roots keep alive.** It does
not matter how the set was computed: the completing transaction's validation
is what makes it sound. -/
theorem valid_contains_reach (valid : markValid w objects roots marks errors = true) {h : Hash}
    (reach : Reach w objects roots h) : h ∈ marks := by
  simp only [markValid, Bool.and_eq_true, List.all_eq_true, Bool.or_eq_true, decide_eq_true_eq,
    Bool.not_eq_true'] at valid
  obtain ⟨⟨rootsOk, marksOk⟩, errorsOk⟩ := valid
  induction reach with
  | root isRoot act =>
    rcases rootsOk _ isRoot with marked | reported
    · exact marked
    · exact absurd act (by simp [errorsOk _ reported])
  | step _ ref act ih =>
    rcases (marksOk _ ih).2 _ ref with marked | reported
    · exact marked
    · exact absurd act (by simp [errorsOk _ reported])

/-- Every marked hash is an active object. -/
theorem valid_marks_active (valid : markValid w objects roots marks errors = true) {h : Hash}
    (marked : h ∈ marks) : isActive objects h = true := by
  simp only [markValid, Bool.and_eq_true, List.all_eq_true] at valid
  exact (valid.1.2 h marked).1

/-- Validity depends on the catalog only through which hashes are active. -/
theorem markValid_congr {other : List Obj} (same : ∀ h, isActive other h = isActive objects h) :
    markValid w other roots marks errors = markValid w objects roots marks errors := by
  simp [markValid, same]

/-- Stamping keeps the hash. -/
@[simp] theorem stamp_hash (cutoff : Nat) (marks : List Hash) (o : Obj) :
    (stamp cutoff marks o).hash = o.hash := by
  unfold stamp
  split
  · split
    · rfl
    · split <;> rfl
  · rfl

/-- Stamping keeps a row active or tombstoned as it was. -/
@[simp] theorem stamp_tombstoned (cutoff : Nat) (marks : List Hash) (o : Obj) :
    (stamp cutoff marks o).tombstoned = o.tombstoned := by
  unfold stamp
  split
  · split
    · rfl
    · split <;> rfl
  · rfl

/-- Stamping keeps a row active or tombstoned as it was. -/
@[simp] theorem stamp_active (cutoff : Nat) (marks : List Hash) (o : Obj) :
    (stamp cutoff marks o).active = o.active := by
  simp [Obj.active]

/-- Stamping changes no hash's activity. -/
@[simp] theorem isActive_stamp (cutoff : Nat) (marks : List Hash) (objects : List Obj) (h : Hash) :
    isActive (objects.map (stamp cutoff marks)) h = isActive objects h := by
  simp [isActive, List.any_map, Function.comp_def]

/-- A marked active object has no unreferenced time. -/
theorem stamp_marked {cutoff : Nat} {o : Obj} (act : o.active = true) (marked : o.hash ∈ marks) :
    (stamp cutoff marks o).unreferencedSince = none := by
  simp [stamp, act, marked]

/-- An unmarked active object keeps the unreferenced time it had. -/
theorem stamp_unmarked_kept {cutoff since : Nat} {o : Obj} (act : o.active = true)
    (unmarked : o.hash ∉ marks) (had : o.unreferencedSince = some since) :
    (stamp cutoff marks o).unreferencedSince = some since := by
  simp [stamp, act, unmarked, had]

/-- An unmarked active object with no unreferenced time gets the cutoff. -/
theorem stamp_unmarked_set {cutoff : Nat} {o : Obj} (act : o.active = true)
    (unmarked : o.hash ∉ marks) (had : o.unreferencedSince = none) :
    (stamp cutoff marks o).unreferencedSince = some cutoff := by
  simp [stamp, act, unmarked, had]

end Hub.Cache
