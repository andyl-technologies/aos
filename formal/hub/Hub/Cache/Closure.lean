import Hub.Cache.Mark

/-!
# Computing a mark set, and ordering a plan

`Hub.Cache.Mark` says what a marked set must satisfy to become the head
generation (`markValid`) and proves that any set passing that validation
contains everything the roots keep alive. It does not say that such a set
exists. This module supplies one: a marker an implementer can follow, proved
to produce exactly the reachable objects, and proved to pass validation for
every catalog and every set of roots. It also fixes the order in which a
collection plan lists the objects it removes.

## The marker

`markSet w objects roots` is the reachability closure, computed in rounds:

* start from the roots that are active objects;
* one round (`markRound`) looks at every reference of every marked hash and
  keeps those that are active objects (`markRefs`). If all of them are marked
  already the round changes nothing; otherwise it appends them;
* run as many rounds as the catalog has rows (`markRounds`).

`markErrors w objects roots` is the coverage errors of that set: every root,
and every reference of a marked hash, that is not an active object.

The marked list may name a hash more than once. Only membership matters to
`markValid` and to everything built on a generation, so an implementation is
free to keep a set instead.

## Why the catalog's row count is enough rounds

A round that changes something marks at least one active object that was not
marked before, so it raises the number of catalog rows that are active and
marked (`markRound_count`). That number never exceeds the number of rows.
A round that changes nothing leaves a set every later round also leaves alone
(`markRounds_closed`). So after as many rounds as there are rows, either some
round changed nothing, or every row is active and marked; in both cases every
active reference of a marked hash is marked (`markSet_closed`). An
implementation may stop at the first round that changes nothing; the result
is the same list.

## What the marker guarantees

The computed set is exactly the set the roots keep alive (`markSet_reach`,
`reach_markSet`), and it passes validation together with the computed errors
(`markSet_valid`). So a correct marker's completion is refused only when the
cache epoch moved between begin and complete, never because of what it
marked. The generation is clean exactly when nothing dangles:
`markErrors_nil` gives the sufficient condition and `mem_markErrors` says
what every reported error is.

## Ordering a plan

A plan removes narinfos, and a narinfo may be removed only while nothing still
stored refers to it. A plan that lists a store path before the paths it
refers to can be applied front to back without ever leaving a stored narinfo
whose reference is gone.

That order exists because references are acyclic apart from self-reference.
`World.Ranked w rank` states it: every store path refers only to paths of
strictly lower rank, itself excepted. Nix store paths satisfy this, because a
path can only refer to paths that existed when it was built; a suitable rank
is the length of the longest reference chain below a path. The rank is a
hypothesis of the ordering theorem, not a field of the catalog, and
`ranked_example` shows the hypothesis can be met by a world with a reference
in it.

`byRank rank hashes` sorts highest rank first. It keeps exactly the hashes it
was given (`mem_byRank`), and in its output a later entry never refers to an
earlier one other than itself (`byRank_referrersFirst`): referrers come
first.

## Theorems

* `countP_lt_of_mem`: a predicate that holds wherever another does, and at
  one more member of the list, counts strictly more.
* `mem_markRefs`: what one round looks at.
* `markRound_sub`, `markRounds_sub`: rounds only add.
* `markRound_closed`, `markRounds_closed`: a round that has nothing to add
  changes nothing, and neither does any number of further rounds.
* `markRound_count`: a round with something to add marks one more catalog
  row.
* `markRounds_progress`: after `n` rounds the set is closed or `n` more
  catalog rows are marked.
* `markRound_reach`, `markRounds_reach`: rounds add only reachable objects.
* `markSet_reach`: every computed mark is kept alive by the roots.
* `markSet_closed`: every active reference of a computed mark is marked.
* `markSet_valid`: the computed marks and errors pass validation.
* `reach_markSet`: everything the roots keep alive is marked.
* `markErrors_nil`: no dangling root and no dangling reference of a reachable
  object means no coverage error.
* `mem_markErrors`: every coverage error is an inactive root or an inactive
  reference of a reachable object.
* `mem_byRank`: sorting keeps exactly the hashes given.
* `byRank_referrersFirst`: in the sorted list, no entry is referred to by a
  later, different entry.
* `ranked_example`: a world with a reference has a rank.
-/

namespace Hub.Cache

/-! ## Counting -/

/-- If one predicate holds wherever another does, and also at a member of the
list where the other fails, it counts strictly more members. -/
theorem countP_lt_of_mem {α : Type} {p q : α → Bool} {l : List α}
    (imp : ∀ a, p a = true → q a = true) {x : α} (mem : x ∈ l) (px : p x = false)
    (qx : q x = true) : l.countP p < l.countP q := by
  induction l with
  | nil => cases mem
  | cons a t ih =>
    rw [List.countP_cons, List.countP_cons]
    rcases List.mem_cons.mp mem with here | later
    · subst here
      have rest : t.countP p ≤ t.countP q := List.countP_mono_left fun a _ => imp a
      simp only [px, qx]
      simp only [Bool.false_eq_true, ite_false, ite_true]
      omega
    · have rest := ih later
      have head : (if p a = true then 1 else 0) ≤ (if q a = true then 1 else 0) := by
        by_cases pa : p a = true
        · simp [pa, imp a pa]
        · simp [pa]
      omega

/-! ## The marker -/

/-- What one round looks at: the references of the marked hashes that are
active objects. -/
def markRefs (w : World) (objects : List Obj) (marked : List Hash) : List Hash :=
  (marked.flatMap w.refsOf).filter fun r => isActive objects r

/-- One round of marking: add every active object referred to by a marked
one, or change nothing when all of them are marked already. -/
def markRound (w : World) (objects : List Obj) (marked : List Hash) : List Hash :=
  if (markRefs w objects marked).all fun r => decide (r ∈ marked) then marked
  else marked ++ markRefs w objects marked

/-- A number of rounds of marking, one after another. -/
def markRounds (w : World) (objects : List Obj) : Nat → List Hash → List Hash
  | 0, marked => marked
  | n + 1, marked => markRounds w objects n (markRound w objects marked)

/-- The computed mark set: the roots that are active objects, closed under
"an active object referred to by a marked one" by as many rounds as the
catalog has rows. -/
def markSet (w : World) (objects : List Obj) (roots : List Hash) : List Hash :=
  markRounds w objects objects.length (roots.filter fun r => isActive objects r)

/-- The computed coverage errors: every root, and every reference of a marked
hash, that is not an active object. -/
def markErrors (w : World) (objects : List Obj) (roots : List Hash) : List Hash :=
  (roots ++ (markSet w objects roots).flatMap w.refsOf).filter fun e => !isActive objects e

/-- How many catalog rows are active and marked. The measure that bounds the
number of rounds. -/
def markedRows (objects : List Obj) (marked : List Hash) : Nat :=
  objects.countP fun o => o.active && decide (o.hash ∈ marked)

variable {w : World} {objects : List Obj} {roots : List Hash}

/-! ## Rounds -/

/-- A round looks at exactly the active references of the marked hashes. -/
theorem mem_markRefs {marked : List Hash} {r : Hash} :
    r ∈ markRefs w objects marked ↔
      (∃ h ∈ marked, r ∈ w.refsOf h) ∧ isActive objects r = true := by
  simp only [markRefs, List.mem_filter, List.mem_flatMap]

/-- A round keeps everything marked. -/
theorem markRound_sub {marked : List Hash} {h : Hash} (mem : h ∈ marked) :
    h ∈ markRound w objects marked := by
  unfold markRound
  split
  · exact mem
  · exact List.mem_append_left _ mem

/-- Any number of rounds keeps everything marked. -/
theorem markRounds_sub (n : Nat) {marked : List Hash} {h : Hash} (mem : h ∈ marked) :
    h ∈ markRounds w objects n marked := by
  induction n generalizing marked with
  | zero => exact mem
  | succ n ih => exact ih (markRound_sub mem)

/-- A round with nothing to add changes nothing. -/
theorem markRound_closed {marked : List Hash}
    (closed : ((markRefs w objects marked).all fun r => decide (r ∈ marked)) = true) :
    markRound w objects marked = marked := by
  simp only [markRound, closed, ite_true]

/-- Once a round has nothing to add, no later round changes anything. -/
theorem markRounds_closed (n : Nat) {marked : List Hash}
    (closed : ((markRefs w objects marked).all fun r => decide (r ∈ marked)) = true) :
    markRounds w objects n marked = marked := by
  induction n with
  | zero => rfl
  | succ n ih =>
    simp only [markRounds]
    rw [markRound_closed closed]
    exact ih

/-- **A round with something to add marks one more catalog row.** What it
adds is an active object, so some active row carries its hash, and that row
was not counted before. -/
theorem markRound_count {marked : List Hash}
    (open_ : ((markRefs w objects marked).all fun r => decide (r ∈ marked)) ≠ true) :
    markedRows objects marked + 1 ≤ markedRows objects (markRound w objects marked) := by
  have grown : markRound w objects marked = marked ++ markRefs w objects marked := by
    simp only [markRound, open_]
    rfl
  have new : ∃ r ∈ markRefs w objects marked, r ∉ marked := by
    apply Classical.byContradiction
    intro none
    apply open_
    simp only [List.all_eq_true, decide_eq_true_eq]
    intro r mem
    apply Classical.byContradiction
    intro absent
    exact none ⟨r, mem, absent⟩
  obtain ⟨r, mem, absent⟩ := new
  obtain ⟨o, row, same, act⟩ := isActive_iff.mp (mem_markRefs.mp mem).2
  rw [grown]
  apply countP_lt_of_mem (x := o) _ row
  · simp only [act, Bool.true_and, decide_eq_false_iff_not, same]
    exact absent
  · simp only [act, Bool.true_and, decide_eq_true_eq, same]
    exact List.mem_append_right _ mem
  · intro a counted
    simp only [Bool.and_eq_true, decide_eq_true_eq] at counted ⊢
    exact ⟨counted.1, List.mem_append_left _ counted.2⟩

/-- After `n` rounds, either the set has nothing more to add, or `n` more
catalog rows are marked than at the start. -/
theorem markRounds_progress (n : Nat) (marked : List Hash) :
    ((markRefs w objects (markRounds w objects n marked)).all fun r =>
        decide (r ∈ markRounds w objects n marked)) = true ∨
      markedRows objects marked + n ≤ markedRows objects (markRounds w objects n marked) := by
  induction n generalizing marked with
  | zero => exact .inr (Nat.le_refl _)
  | succ n ih =>
    by_cases closed : ((markRefs w objects marked).all fun r => decide (r ∈ marked)) = true
    · rw [markRounds_closed (n + 1) closed]
      exact .inl closed
    · simp only [markRounds]
      rcases ih (markRound w objects marked) with done | more
      · exact .inl done
      · have one := markRound_count closed
        exact .inr (by omega)

/-- A round adds only objects the roots keep alive. -/
theorem markRound_reach {marked : List Hash}
    (sound : ∀ h ∈ marked, Reach w objects roots h) :
    ∀ h ∈ markRound w objects marked, Reach w objects roots h := by
  intro h mem
  unfold markRound at mem
  split at mem
  · exact sound h mem
  · rcases List.mem_append.mp mem with old | new
    · exact sound h old
    · obtain ⟨⟨from_, marked_, ref⟩, act⟩ := mem_markRefs.mp new
      exact .step (sound from_ marked_) ref act

/-- Any number of rounds adds only objects the roots keep alive. -/
theorem markRounds_reach (n : Nat) {marked : List Hash}
    (sound : ∀ h ∈ marked, Reach w objects roots h) :
    ∀ h ∈ markRounds w objects n marked, Reach w objects roots h := by
  induction n generalizing marked with
  | zero => exact sound
  | succ n ih => exact ih (markRound_reach sound)

/-! ## The computed set -/

/-- **The marker marks nothing it should not.** Every computed mark is kept
alive by the roots, and so is an active object. -/
theorem markSet_reach {h : Hash} (marked : h ∈ markSet w objects roots) :
    Reach w objects roots h := by
  refine markRounds_reach objects.length ?_ h marked
  intro r mem
  obtain ⟨isRoot, act⟩ := List.mem_filter.mp mem
  exact .root isRoot act

/-- **The catalog's row count is enough rounds.** Every active object
referred to by a computed mark is itself marked. -/
theorem markSet_closed {h r : Hash} (marked : h ∈ markSet w objects roots)
    (ref : r ∈ w.refsOf h) (act : isActive objects r = true) : r ∈ markSet w objects roots := by
  rcases markRounds_progress (w := w) (objects := objects) objects.length
      (roots.filter fun r => isActive objects r) with closed | full
  · simp only [List.all_eq_true, decide_eq_true_eq] at closed
    exact closed r (mem_markRefs.mpr ⟨⟨h, marked, ref⟩, act⟩)
  · -- Every round added a row, so every row is active and marked.
    have bound : markedRows objects (markSet w objects roots) ≤ objects.length :=
      List.countP_le_length
    have all : markedRows objects (markSet w objects roots) = objects.length := by
      simp only [markSet] at bound ⊢
      omega
    obtain ⟨o, row, same, _⟩ := isActive_iff.mp act
    have counted := List.countP_eq_length.mp all o row
    simp only [Bool.and_eq_true, decide_eq_true_eq] at counted
    rw [← same]
    exact counted.2

/-- **The computed marks and errors pass validation**, for every catalog and
every set of roots. A marker that follows `markSet` and `markErrors` is
refused at completion only when the cache epoch moved. -/
theorem markSet_valid (w : World) (objects : List Obj) (roots : List Hash) :
    markValid w objects roots (markSet w objects roots) (markErrors w objects roots) = true := by
  simp only [markValid, Bool.and_eq_true, List.all_eq_true, Bool.or_eq_true, decide_eq_true_eq,
    Bool.not_eq_true']
  refine ⟨⟨?_, ?_⟩, ?_⟩
  · intro r isRoot
    cases act : isActive objects r with
    | true =>
      exact .inl (markRounds_sub objects.length (List.mem_filter.mpr ⟨isRoot, act⟩))
    | false =>
      refine .inr (List.mem_filter.mpr ⟨List.mem_append_left _ isRoot, ?_⟩)
      simp only [act, Bool.not_false]
  · intro h marked
    refine ⟨(markSet_reach marked).active, ?_⟩
    intro r ref
    cases act : isActive objects r with
    | true => exact .inl (markSet_closed marked ref act)
    | false =>
      refine .inr (List.mem_filter.mpr ⟨List.mem_append_right _ ?_, ?_⟩)
      · exact List.mem_flatMap.mpr ⟨h, marked, ref⟩
      · simp only [act, Bool.not_false]
  · intro e mem
    have inactive := (List.mem_filter.mp mem).2
    simpa only [Bool.not_eq_true'] using inactive

/-- **The marker misses nothing.** Everything the roots keep alive is
marked. -/
theorem reach_markSet {h : Hash} (reach : Reach w objects roots h) :
    h ∈ markSet w objects roots :=
  valid_contains_reach (markSet_valid w objects roots) reach

/-- **No dangling root and no dangling reference means a clean generation.**
If every root is an active object, and every reference of every object the
roots keep alive is an active object, the marker reports no coverage
error. -/
theorem markErrors_nil (rootsActive : ∀ r ∈ roots, isActive objects r = true)
    (refsActive : ∀ h, Reach w objects roots h → ∀ r ∈ w.refsOf h, isActive objects r = true) :
    markErrors w objects roots = [] := by
  simp only [markErrors, List.filter_eq_nil_iff, List.mem_append, List.mem_flatMap,
    Bool.not_eq_true', Bool.not_eq_false]
  rintro e (isRoot | ⟨h, marked, ref⟩)
  · exact rootsActive e isRoot
  · exact refsActive h (markSet_reach marked) e ref

/-- **Every coverage error is real.** A reported hash is not an active
object, and it is a root or a reference of an object the roots keep alive. -/
theorem mem_markErrors {e : Hash} (mem : e ∈ markErrors w objects roots) :
    isActive objects e = false ∧ (e ∈ roots ∨ ∃ h, Reach w objects roots h ∧ e ∈ w.refsOf h) := by
  obtain ⟨source, inactive⟩ := List.mem_filter.mp mem
  refine ⟨by simpa only [Bool.not_eq_true'] using inactive, ?_⟩
  rcases List.mem_append.mp source with isRoot | isRef
  · exact .inl isRoot
  · obtain ⟨h, marked, ref⟩ := List.mem_flatMap.mp isRef
    exact .inr ⟨h, markSet_reach marked, ref⟩

/-! ## Ordering a plan -/

/-- References are acyclic apart from self-reference: `rank` strictly
decreases along every reference to another store path. Nix store paths
satisfy this, a store path being built only from paths that already exist;
the length of the longest reference chain below a path is such a rank. -/
structure World.Ranked (w : World) (rank : Hash → Nat) : Prop where
  /-- A store path refers only to paths of strictly lower rank, itself excepted. -/
  refs_lower : ∀ h r, r ∈ w.refsOf h → r ≠ h → rank r < rank h

/-- The hashes sorted highest rank first: the order in which a plan lists the
objects it removes, so that every store path comes before the paths it refers
to. -/
def byRank (rank : Hash → Nat) (hashes : List Hash) : List Hash :=
  hashes.mergeSort fun a b => decide (rank b ≤ rank a)

/-- Sorting keeps exactly the hashes it was given. -/
theorem mem_byRank {rank : Hash → Nat} {hashes : List Hash} {h : Hash} :
    h ∈ byRank rank hashes ↔ h ∈ hashes :=
  List.mem_mergeSort

/-- **Referrers come first.** In the sorted list a later entry never refers
to an earlier one other than itself, so removing the entries front to back
never removes a narinfo that a later, still stored entry refers to. -/
theorem byRank_referrersFirst {w : World} {rank : Hash → Nat} (ranked : w.Ranked rank)
    (hashes : List Hash) :
    (byRank rank hashes).Pairwise fun a b => a = b ∨ a ∉ w.refsOf b := by
  have sorted : (byRank rank hashes).Pairwise fun a b => decide (rank b ≤ rank a) = true := by
    refine List.pairwise_mergeSort ?_ ?_ hashes
    · intro a b c ab bc
      simp only [decide_eq_true_eq] at ab bc ⊢
      omega
    · intro a b
      simp only [Bool.or_eq_true, decide_eq_true_eq]
      omega
  refine sorted.imp ?_
  intro a b order
  simp only [decide_eq_true_eq] at order
  by_cases same : a = b
  · exact .inl same
  · refine .inr fun ref => ?_
    have lower := ranked.refs_lower b a ref same
    omega

/-- The ranking hypothesis can be met by a world that has a reference: store
path 1 refers to store path 2, and takes rank 1 above it. -/
theorem ranked_example :
    ({ narOf := fun h => h, refsOf := fun h => if h = 1 then [2] else [], quota := 0 } : World).Ranked
      (fun h => if h = 1 then 1 else 0) := by
  refine ⟨fun h r ref other => ?_⟩
  by_cases one : h = 1
  · simp only [one, ite_true, List.mem_singleton] at ref
    subst one
    subst ref
    decide
  · simp only [one, ite_false] at ref
    cases ref

end Hub.Cache
