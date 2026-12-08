import Hub.Epoch.Invariant

/-!
# An instance: sweeping unreferenced objects

The smallest resource that shows how `Hub.Epoch` is instantiated, and the one
the reference executable replays. It is the shape of every Hub collector: a
set of stored objects, a set of references that keep objects alive, and a
collector whose plan is a list of objects to delete.

* A `Store` holds the objects that exist and the objects something refers to.
* A `Change` is a writer's mutation: `put` stores an object, `ref` makes
  something depend on an object (a root, a reference edge, a write ticket
  that is about to publish it), `unref` removes a dependency.
* A plan is a list of objects to delete. It is `safe` for a store when none
  of them is referenced.
* `quiet` classes only `unref` as safe to commit without bumping the epoch:
  removing a reference cannot make a deletion plan unsafe (`quiet_sound`).
  `ref` must bump, because it can (`ref_not_harmless`).

A `ref` checks in its own transaction that the object it names exists (a
foreign key or a lock on the object's row), so a reference to an object that
a collection has already deleted is not created. With that and the epoch, no
reachable store holds a reference to a missing object (`referenced_stored`).

## The Hub instance of the counterexample

Beginning a cache write ticket makes a writer depend on an object key, and
today it does not advance the cache epoch. `quiet_ref_deletes_referenced` is
that design with the names removed: the collector captures, plans to delete
an unreferenced object, a writer starts depending on the object without
bumping, and the collector's apply still passes its epoch comparison. The
store ends with a reference to an object that no longer exists. The
specification therefore requires every mutation that creates a dependency to
bump the epoch in its own transaction, and `quiet_ref_refused` shows the
reference model refusing the quiet form.

## Theorems

* `quiet_sound`: the mutation class that skips the bump is harmless.
* `ref_not_harmless`: adding a reference can invalidate a plan, so it may not
  skip the bump.
* `Kept.step`, `referenced_stored`: in every reachable store, every
  referenced object exists.
* `quiet_ref_refused`: a reference that tries to skip the bump is refused
  with the reason `mustBump`.
* `quiet_ref_deletes_referenced`: if references may skip the bump, a stale
  plan applies and deletes an object that is referenced.
-/

namespace Hub.Epoch.Sweep

/-- The objects that exist and the objects something depends on. -/
structure Store (ο : Type) where
  /-- The objects that exist. -/
  stored : List ο
  /-- The objects something refers to. A collector must not delete these. -/
  referenced : List ο
  deriving DecidableEq, Repr

/-- A writer's mutation. -/
inductive Change (ο : Type) where
  /-- Store an object. -/
  | put (o : ο)
  /-- Start depending on an object. Takes effect only if the object exists,
  which the writer's transaction checks on the object's own row. -/
  | ref (o : ο)
  /-- Stop depending on an object. -/
  | unref (o : ο)
  deriving DecidableEq, Repr

variable {ο κ : Type} [DecidableEq ο]

/-- What a mutation does to the store. -/
def change : Change ο → Store ο → Store ο
  | .put o, st => { st with stored := if o ∈ st.stored then st.stored else o :: st.stored }
  | .ref o, st =>
    { st with
      referenced :=
        if o ∈ st.stored ∧ o ∉ st.referenced then o :: st.referenced else st.referenced }
  | .unref o, st => { st with referenced := st.referenced.filter fun x => decide (x ≠ o) }

/-- What applying a plan does: the listed objects are deleted. -/
def sweep (plan : List ο) (st : Store ο) : Store ο :=
  { st with stored := st.stored.filter fun x => decide (x ∉ plan) }

/-- Whether a plan is valid for a store: it deletes nothing referenced. -/
def safe (plan : List ο) (st : Store ο) : Bool :=
  plan.all fun o => decide (o ∉ st.referenced)

/-- The sweep as a `Hub.Epoch.System`. -/
def system : System (Store ο) (Change ο) (List ο) :=
  { act := change, run := sweep, valid := safe }

/-- The mutations that may skip the bump: removing a reference. -/
def quiet : Change ο → Bool
  | .unref _ => true
  | .put _ => false
  | .ref _ => false

/-- Removing a reference cannot make a deletion plan unsafe. -/
theorem quiet_sound : Sound (system : System (Store ο) (Change ο) (List ο)) quiet := by
  intro m isQuiet p st valid
  cases m with
  | put o => cases isQuiet
  | ref o => cases isQuiet
  | unref o =>
    simp only [system, safe, change, List.all_eq_true, decide_eq_true_eq, List.mem_filter,
      not_and] at valid ⊢
    exact fun x hx hmem => absurd hmem (valid x hx)

/-- Adding a reference can invalidate a plan: a plan to delete object 1 is
safe while nothing refers to it and unsafe afterwards. -/
theorem ref_not_harmless :
    ¬ (system : System (Store Nat) (Change Nat) (List Nat)).Harmless (.ref 1) := by
  intro harmless
  have broken := harmless [1] ⟨[1], []⟩ (by decide)
  revert broken
  decide

/-- Every referenced object exists. -/
def Kept (st : Store ο) : Prop :=
  ∀ o ∈ st.referenced, o ∈ st.stored

/-- A mutation keeps every referenced object in existence. -/
theorem Kept.change {st : Store ο} (kept : Kept st) (m : Change ο) : Kept (change m st) := by
  intro o ho
  cases m with
  | put x =>
    simp only [Sweep.change] at ho ⊢
    split
    · exact kept o ho
    · exact List.mem_cons_of_mem _ (kept o ho)
  | ref x =>
    simp only [Sweep.change] at ho ⊢
    split at ho
    · next guard =>
      simp only [List.mem_cons] at ho
      rcases ho with rfl | ho
      · exact guard.1
      · exact kept o ho
    · exact kept o ho
  | unref x =>
    simp only [Sweep.change, List.mem_filter] at ho ⊢
    exact kept o ho.1

/-- Every step of the protocol keeps every referenced object in existence. -/
theorem Kept.step [DecidableEq κ] {s t : State (Store ο) (List ο) κ}
    (inv : Inv system s) (kept : Kept s.resource) (step : Step system quiet s t) :
    Kept t.resource := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | mutate m expect => exact kept.change m
  | quiet m => exact kept.change m
  | capture c => exact kept
  | plan c p =>
    simp only [apply]
    split <;> exact kept
  | apply c =>
    obtain ⟨cap, p, hc, hp, _⟩ := ready_iff.mp allowed
    have valid := apply_plan_valid inv hc hp allowed
    simp only [apply, hc, hp]
    intro o ho
    simp only [system, safe, List.all_eq_true, decide_eq_true_eq] at valid
    simp only [system, sweep, List.mem_filter, decide_eq_true_eq]
    exact ⟨kept o ho, fun planned => valid o planned ho⟩
  | crash c => exact kept

/-- In every store reachable from an empty one, every referenced object
exists: no collection deletes an object something depends on, whatever the
interleaving of writers and collectors. -/
theorem referenced_stored [DecidableEq κ] {s : State (Store ο) (List ο) κ}
    (run : Star (Step system quiet) (State.initial ⟨[], []⟩) s) : Kept s.resource := by
  have both : Inv system s ∧ Kept s.resource := by
    refine Star.invariant
      (inv := fun u : State (Store ο) (List ο) κ => Inv system u ∧ Kept u.resource) ?_ run
      ⟨Inv.initial system _, fun _ h => nomatch h⟩
    rintro u v ⟨inv, kept⟩ step
    exact ⟨inv.step quiet_sound step, Kept.step inv kept step⟩
  exact both.2

/-- A reference that tries to skip the bump is refused. -/
theorem quiet_ref_refused (s : State (Store ο) (List ο) κ) (o : ο) :
    check system quiet s (.quiet (.ref o)) = .error .mustBump := by
  simp [check, checkWith, Allowed, quiet, reason]

/-- A store holding object 1, unreferenced. -/
def example0 : State (Store Nat) (List Nat) Nat := State.initial ⟨[1], []⟩

/-- **A mutation that skips the bump lets a stale plan apply.** With every
mutation classed as quiet: collector 0 captures epoch 0 and plans to delete
object 1, which nothing references. A writer starts depending on object 1
without bumping the epoch. The collector's apply compares epoch 0 with epoch
0 and commits. The applied plan was not valid when applied, and the store
ends with a reference to an object that no longer exists. -/
theorem quiet_ref_deletes_referenced :
    ∃ t, Star (Step system (fun _ => true)) example0 t ∧
      (∃ a ∈ t.applied, a.valid = false) ∧
      1 ∈ t.resource.referenced ∧ 1 ∉ t.resource.stored := by
  refine ⟨apply system (apply system (apply system (apply system example0 (.capture 0))
    (.plan 0 [1])) (.quiet (.ref 1))) (.apply 0), ?_, ?_, ?_, ?_⟩
  · exact .tail (.tail (.tail (.single ⟨.capture 0, trivial, rfl⟩) ⟨.plan 0 [1], by decide, rfl⟩)
      ⟨.quiet (.ref 1), rfl, rfl⟩) ⟨.apply 0, by decide, rfl⟩
  · exact ⟨⟨0, 0, [1], false⟩, by decide, rfl⟩
  · decide
  · decide

end Hub.Epoch.Sweep
