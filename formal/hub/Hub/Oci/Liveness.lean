import Hub.Oci.Safety

/-!
# The OCI registry: every record has an exit

A registry that runs for years must not accumulate a run that cannot finish,
a lock nobody can release, or garbage nobody can collect. Each theorem here
says that from every reachable state some continuation reaches the exit. No
schedule is promised and no fairness is assumed; what is ruled out is the
state with no way forward.

## The exit from `applying`

An applying run holds the registry lock, and every catalog-affecting writer
is refused while it does. So an applying run that cannot finish stops every
push to the registry. The protocol gives it an exit that depends on nothing
outside the database:

1. every action that is not terminal can be recorded dead (`giveUp`): out of
   attempts, or abandoned by an operator;
2. a run whose actions are all terminal can be finalized, whatever the mix
   of confirmed and dead: rows that had a delete request recorded are
   removed and their unconfirmed placements recorded as leaked; rows that
   never had one are restored.

`applying_can_complete` is the proof. `Hub.Oci.Counterexample.rigid_stuck`
shows the protocol without `giveUp`, where finalize demands every action
confirmed, held forever by one object that was replaced after the plan
observed it.

## Garbage

`garbage_collectable` walks the whole collection of one unreferenced row:
plan, apply, record the request, provider delete, confirm, finalize. It
assumes nothing but the invariant, a free lock and fence, and that the row is
unrooted and unreferenced; the unreferenced stamp it needs is always there
(`Inv.grace`), so no row waits forever for a planner to stamp it. It is
stated for a row on one placement; more placements repeat the middle three
steps.

## Theorems

* `apply_finalize`, `apply_confirm`, `apply_giveUp`: the state after each of
  those steps.
* `planned_can_abort`: a planned run can be aborted.
* `actions_can_settle`: every action of an applying run can reach a terminal
  phase.
* `applying_can_complete`: an applying run can reach `complete`, releasing
  the lock.
* `lock_can_release`, `fence_can_release`, `can_unlock`: the lock and the
  fence can always be released, so a refused writer can always be admitted
  later.
* `claim_can_release`: a claim can always be released.
* `parentsAll_mono`, `parentsAll_rewrite`: scans of the manifests naming a
  digest under a weaker test and after a rewrite.
* `dispatch_step`, `delete_step`, `confirm_step`, `finalize_step`: the four
  steps that remove one tombstoned row.
* `garbage_collectable`: an unrooted, unreferenced row can be collected.
-/

namespace Hub.Oci

variable {s : State}

/-! ## Runs -/

/-- What `finalize` does when the run exists. -/
theorem apply_finalize {r : Nat} {run : Run} (hr : s.runs r = some run) :
    apply s (.finalize r) =
      { s with
        lock := none
        epoch := s.epoch + 1
        blobs := settle s.blobs
        runs := s.runs.set r (run.finalized s) } := by
  simp only [apply, hr]

/-- What `confirm` does when the action exists. -/
theorem apply_confirm {r i : Nat} {run : Run} {a : Action}
    (ha : s.action r i = some (run, a)) :
    apply s (.confirm r i) = { s with runs := s.runs.set r (run.setPhase i a .confirmed) } := by
  simp only [apply, ha]

/-- What `giveUp` does when the action exists. -/
theorem apply_giveUp {r i : Nat} {run : Run} {a : Action} (ha : s.action r i = some (run, a)) :
    apply s (.giveUp r i) = { s with runs := s.runs.set r (run.setPhase i a .dead) } := by
  simp only [apply, ha]

/-- A planned run can be aborted in one step. -/
theorem planned_can_abort {r : Nat} {run : Run} (hr : s.runs r = some run)
    (planned : run.phase = .planned) :
    CanReach Step (fun t => ∃ after, t.runs r = some after ∧ after.phase = .aborted) s := by
  refine CanReach.after ⟨.abort r, by simp [Allowed, guard, hr, planned], rfl⟩ (CanReach.now ?_)
  exact ⟨{ run with phase := .aborted }, by simp [apply, hr, Map.set], rfl⟩

/-- Every action of the run that holds the lock can reach a terminal phase:
each unfinished one is recorded dead. The lock and the fence are as they
were. -/
theorem actions_can_settle (r : Nat) (fence : Option Nat) :
    ∀ (n : Nat) (s : State) (run : Run), s.lock = some r → s.fence = fence →
      s.runs r = some run → pending run.actions = n →
      CanReach Step
        (fun t => t.lock = some r ∧ t.fence = fence ∧
          ∃ after, t.runs r = some after ∧ pending after.actions = 0) s := by
  intro n
  induction n using Nat.strongRecOn with
  | _ n ih =>
    intro s run lock fenced hr count
    by_cases done : n = 0
    · exact CanReach.now ⟨lock, fenced, run, hr, count.trans done⟩
    · obtain ⟨i, a, hi, live⟩ := pending_pos run.actions (by omega)
      have ha : s.action r i = some (run, a) := State.action_eq.mpr ⟨hr, hi⟩
      have ok : Allowed s (.giveUp r i) := by simp [Allowed, guard, lock, ha, live]
      have fewer : pending (run.setPhase i a .dead).actions < n := by
        rw [← count]
        exact pending_set_lt run.actions i a hi live
      refine CanReach.after ⟨.giveUp r i, ok, rfl⟩ ?_
      rw [apply_giveUp ha]
      exact ih _ fewer _ (run.setPhase i a .dead) lock fenced (by simp [Map.set]) rfl

/-- **An applying run always has an exit.** From any state in which a run
holds the lock, some continuation finalizes it: the run is `complete` and the
lock is free. Nothing outside the database has to cooperate. -/
theorem applying_can_complete {r : Nat} (held : s.lock = some r)
    (exists_ : (s.runs r).isSome = true) :
    CanReach Step
      (fun t => t.lock = none ∧ t.fence = s.fence ∧
        ∃ after, t.runs r = some after ∧ after.phase = .complete) s := by
  obtain ⟨run, hr⟩ := Option.isSome_iff_exists.mp exists_
  obtain ⟨t, reach, lock, fenced, settled, hs, zero⟩ :=
    actions_can_settle r s.fence _ s run held rfl hr rfl
  refine CanReach.extend reach ?_
  have ok : Allowed t (.finalize r) := by
    simp only [Allowed, guard, lock, hs, beq_self_eq_true, Bool.true_and]
    exact pending_zero settled.actions zero
  refine CanReach.after ⟨.finalize r, ok, rfl⟩ (CanReach.now ?_)
  rw [apply_finalize hs]
  exact ⟨rfl, fenced, settled.finalized t, by simp [Map.set], rfl⟩

/-- The registry lock can always be released: its run can finish. -/
theorem lock_can_release (inv : Inv s) {r : Nat} (held : s.lock = some r) :
    CanReach Step (fun t => t.lock = none ∧ t.fence = s.fence) s := by
  obtain ⟨run, hr, _⟩ := lock_has_live_run inv held
  obtain ⟨t, reach, free, fenced, _⟩ := applying_can_complete held (by simp [hr])
  exact ⟨t, reach, free, fenced⟩

/-- The purge fence can always be released, in one step, by its operation. -/
theorem fence_can_release {op : Nat} (held : s.fence = some op) :
    CanReach Step (fun t => t.fence = none ∧ t.lock = s.lock) s :=
  CanReach.after ⟨.fenceRelease op, by simp [Allowed, guard, held], rfl⟩
    (CanReach.now ⟨rfl, rfl⟩)

/-- From every reachable state the registry can become unlocked, so a writer
that was refused can always be admitted later. -/
theorem can_unlock (inv : Inv s) : CanReach Step (fun t => t.lock = none ∧ t.fence = none) s := by
  have unlock : CanReach Step (fun t => t.lock = none ∧ t.fence = s.fence) s := by
    cases held : s.lock with
    | none => exact CanReach.now ⟨held, rfl⟩
    | some r => exact lock_can_release inv held
  obtain ⟨t, reach, free, fenced⟩ := unlock
  refine CanReach.extend reach ?_
  cases held : t.fence with
  | none => exact CanReach.now ⟨free, held⟩
  | some op =>
    obtain ⟨u, more, unfenced, same⟩ := fence_can_release held
    exact ⟨u, more, same.trans free, unfenced⟩

/-- A claim can always be released: a session that will never finish does
not hold its digest forever. -/
theorem claim_can_release {d : Nat} (held : (s.claims d).isSome = true) :
    CanReach Step (fun t => t.claims d = none) s :=
  CanReach.after ⟨.releaseClaim d, by simp [Allowed, guard, held], rfl⟩
    (CanReach.now (by simp [apply, Map.erase]))

/-! ## Collecting one row -/

/-- A scan that passes a test passes every weaker test. -/
theorem parentsAll_mono {d : Nat} {test test' : Nat → Blob → Bool}
    (h : s.parentsAll d test = true)
    (weaker : ∀ m parent, test m parent = true → test' m parent = true) :
    s.parentsAll d test' = true := by
  unfold State.parentsAll at h ⊢
  refine List.all_eq_true.mpr fun m hm => ?_
  have old := List.all_eq_true.mp h m hm
  cases hsm : s.blobs m with
  | none => rfl
  | some parent =>
    simp only [hsm, Bool.or_eq_true] at old ⊢
    exact old.imp id (weaker m parent)

/-- A scan that finds no manifest naming a digest still finds none after the
rows are rewritten in place with their edges kept. -/
theorem parentsAll_rewrite {t : State} {f : Nat → Blob → Blob} {d : Nat}
    (blobs : ∀ m, t.blobs m = (s.blobs m).map (f m))
    (children : ∀ m row, (f m row).children = row.children) (known : t.known = s.known)
    (orphan : s.parentsAll d (fun _ _ => false) = true) (test : Nat → Blob → Bool) :
    t.parentsAll d test = true := by
  unfold State.parentsAll at orphan ⊢
  rw [known]
  refine List.all_eq_true.mpr fun m hm => ?_
  have old := List.all_eq_true.mp orphan m hm
  rw [blobs m]
  cases hsm : s.blobs m with
  | none => rfl
  | some parent =>
    simp only [hsm, Bool.or_false] at old
    simp only [Option.map_some, children, Bool.or_eq_true]
    exact .inl old

/-- Recording the delete request of a run's only action. -/
theorem dispatch_step {u : State} {r d p w : Nat} {run : Run} {row : Blob}
    (lock : u.lock = some r) (hr : u.runs r = some run)
    (only : run.actions = [⟨d, p, w, .waiting⟩]) (hb : u.blobs d = some row)
    (tomb : row.lifecycle = .tombstoned)
    (orphan : u.parentsAll d (fun _ _ => false) = true) :
    Allowed u (.dispatch r 0) ∧
      (apply u (.dispatch r 0)).lock = some r ∧
      (∃ after, (apply u (.dispatch r 0)).runs r = some after ∧
        after.actions = [⟨d, p, w, .sent⟩]) ∧
      (∃ gone, (apply u (.dispatch r 0)).blobs d = some gone ∧ gone.lifecycle = .deleting) ∧
      (apply u (.dispatch r 0)).store = u.store ∧
      (⟨p, d, w⟩ : Intent) ∈ (apply u (.dispatch r 0)).intents := by
  have ha : u.action r 0 = some (run, ⟨d, p, w, .waiting⟩) :=
    State.action_eq.mpr ⟨hr, by rw [only]; rfl⟩
  have parents := parentsAll_mono orphan
    (test' := fun _ parent => parent.lifecycle == .deleting) (fun _ _ h => by cases h)
  refine ⟨by simp [Allowed, guard, lock, ha, hb, tomb, parents], ?_⟩
  rw [apply_dispatch ha]
  refine ⟨lock, ⟨run.setPhase 0 ⟨d, p, w, .waiting⟩ .sent, by simp [Map.set],
    by simp [Run.setPhase, only]⟩, ⟨markDeleting d d row, ?_, ?_⟩, rfl, List.mem_cons_self⟩
  · show (u.blobs d).map (markDeleting d d) = some (markDeleting d d row)
    rw [hb]
    rfl
  · simp [markDeleting]

/-- The provider acting on the recorded request for an object at the version
the request names. -/
theorem delete_step {u : State} {p d w : Nat} (had : u.store p d = some w)
    (recorded : (⟨p, d, w⟩ : Intent) ∈ u.intents) :
    Allowed u (.providerDelete p d w) ∧ (apply u (.providerDelete p d w)).store p d = none ∧
      (apply u (.providerDelete p d w)).lock = u.lock ∧
      (apply u (.providerDelete p d w)).runs = u.runs ∧
      (apply u (.providerDelete p d w)).blobs = u.blobs :=
  ⟨by simpa [Allowed, guard] using recorded, by simp [apply, had, setObject], rfl, rfl, rfl⟩

/-- Recording the confirmation of a run's only action. -/
theorem confirm_step {u : State} {r d p w : Nat} {run : Run} (lock : u.lock = some r)
    (hr : u.runs r = some run) (only : run.actions = [⟨d, p, w, .sent⟩])
    (absent : u.store p d = none) :
    Allowed u (.confirm r 0) ∧ (apply u (.confirm r 0)).lock = some r ∧
      (∃ after, (apply u (.confirm r 0)).runs r = some after ∧
        after.actions = [⟨d, p, w, .confirmed⟩]) ∧
      (apply u (.confirm r 0)).blobs = u.blobs := by
  have ha : u.action r 0 = some (run, ⟨d, p, w, .sent⟩) :=
    State.action_eq.mpr ⟨hr, by rw [only]; rfl⟩
  refine ⟨by simp [Allowed, guard, lock, ha, absent], ?_⟩
  rw [apply_confirm ha]
  exact ⟨lock, ⟨run.setPhase 0 ⟨d, p, w, .sent⟩ .confirmed, by simp [Map.set],
    by simp [Run.setPhase, only]⟩, rfl⟩

/-- Finalizing a run whose only action is confirmed removes its row. -/
theorem finalize_step {u : State} {r d p w : Nat} {run : Run} {row : Blob}
    (lock : u.lock = some r) (hr : u.runs r = some run)
    (only : run.actions = [⟨d, p, w, .confirmed⟩]) (hb : u.blobs d = some row)
    (gone : row.lifecycle = .deleting) :
    Allowed u (.finalize r) ∧ (apply u (.finalize r)).blobs d = none ∧
      (apply u (.finalize r)).lock = none := by
  refine ⟨by simp [Allowed, guard, lock, hr, only, ActionPhase.terminal], ?_⟩
  rw [apply_finalize hr]
  exact ⟨by simp [settle, hb, gone], rfl⟩

/-- **No permanent garbage.** A catalogued row with no root and no manifest
naming it, in an unlocked registry, can be collected: some continuation
plans, applies, deletes, confirms, and finalizes, leaving no row for the
digest and the lock free. -/
theorem garbage_collectable (inv : Inv s) (free : s.lock = none) (unfenced : s.fence = none)
    {d p r : Nat} {row : Blob} (hb : s.blobs d = some row) (one : row.placed = [p])
    (unrooted : rooted s.roots d = false)
    (orphan : s.parentsAll d (fun _ _ => false) = true) (fresh : s.runs r = none) :
    CanReach Step (fun t => t.blobs d = none ∧ t.lock = none) s := by
  have live := inv.tomb.all_active free hb
  obtain ⟨w, had, _⟩ :=
    inv.store.kept d row p hb (by rw [live]; decide) (by rw [one]; exact List.mem_singleton.mpr rfl)
  obtain ⟨stamped, hsince⟩ :=
    Option.isSome_iff_exists.mp (inv.grace.unrooted_stamped d row hb unrooted)
  -- Plan.
  have ok1 : Allowed s (.plan r s.epoch [d] [(d, p, w)] false (stamped + s.grace + 1)) := by
    simp [Allowed, guard, State.unlocked, free, unfenced, fresh,
      inv.store.store_issued p d w had]
  refine CanReach.after ⟨_, ok1, rfl⟩ ?_
  generalize h1 : apply s (.plan r s.epoch [d] [(d, p, w)] false (stamped + s.grace + 1)) = s1
  have hr1 : s1.runs r =
      some (Run.planned s.epoch [d] [(d, p, w)] false (stamped + s.grace + 1)) := by
    rw [← h1]
    simp [apply, Map.set]
  have same1 : s1.blobs = s.blobs ∧ s1.roots = s.roots ∧ s1.known = s.known ∧
      s1.grace = s.grace ∧ s1.lock = s.lock ∧ s1.fence = s.fence ∧ s1.epoch = s.epoch ∧
      s1.store = s.store := by
    rw [← h1]
    exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  obtain ⟨blobs1, roots1, known1, grace1, lock1, fence1, epoch1, store1⟩ := same1
  -- Apply.
  have ok2 : Allowed s1 (.apply r (stamped + s.grace)) := by
    refine guard_apply_iff.mpr ⟨lock1.trans free, fence1.trans unfenced, _, hr1, rfl,
      epoch1.symm, Nat.lt_succ_self _, (fun h => by cases h), ?_⟩
    intro c hc
    have isD : c = d := by simpa [Run.planned] using hc
    subst isD
    refine collectable_iff.mpr ⟨row, by rw [blobs1]; exact hb, live, ?_, ?_, ?_, ?_⟩
    · unfold unrootedFor
      rw [roots1]
      refine List.all_eq_true.mpr fun root hroot => ?_
      have ne : root.digest ≠ c := fun eq => by
        rw [rooted_iff.mpr ⟨root, hroot, eq⟩] at unrooted
        cases unrooted
      simp [ne]
    · unfold parentsIn State.parentsAll
      rw [known1, blobs1]
      exact parentsAll_mono orphan (fun _ _ h => by cases h)
    · simp [graceOk, hsince, grace1, Run.planned]
    · simp [covered, one, Run.planned]
  refine CanReach.after ⟨_, ok2, rfl⟩ ?_
  have lock2 : (apply s1 (.apply r (stamped + s.grace))).lock = some r :=
    (congrArg State.lock (apply_apply hr1)).trans rfl
  have hr2 : ∃ run, (apply s1 (.apply r (stamped + s.grace))).runs r = some run ∧
      run.actions = [⟨d, p, w, .waiting⟩] := by
    rw [apply_apply hr1]
    exact ⟨{ Run.planned s.epoch [d] [(d, p, w)] false (stamped + s.grace + 1) with
      phase := .applying }, by simp [Map.set], by simp [Run.planned]⟩
  have blobs2 : ∀ m, (apply s1 (.apply r (stamped + s.grace))).blobs m =
      (s.blobs m).map (tombstoneIn [d] (stamped + s.grace) m) := by
    intro m
    rw [apply_apply hr1]
    show (s1.blobs m).map _ = _
    rw [blobs1]
    rfl
  have hb2 : ∃ tomb, (apply s1 (.apply r (stamped + s.grace))).blobs d = some tomb ∧
      tomb.lifecycle = .tombstoned :=
    ⟨tombstoneIn [d] (stamped + s.grace) d row, by rw [blobs2 d, hb]; rfl, by simp [tombstoneIn]⟩
  have orphan2 : (apply s1 (.apply r (stamped + s.grace))).parentsAll d (fun _ _ => false) =
      true := by
    refine parentsAll_rewrite (s := s) (f := tombstoneIn [d] (stamped + s.grace)) blobs2 ?_ ?_
      orphan _
    · intro m parent
      unfold tombstoneIn
      split <;> rfl
    · exact (congrArg State.known (apply_apply hr1)).trans known1
  have store2 : (apply s1 (.apply r (stamped + s.grace))).store p d = some w := by
    have same : (apply s1 (.apply r (stamped + s.grace))).store = s1.store :=
      (congrArg State.store (apply_apply hr1)).trans rfl
    rw [same, store1]
    exact had
  generalize apply s1 (.apply r (stamped + s.grace)) = s2 at *
  obtain ⟨run2, hrun2, only2⟩ := hr2
  obtain ⟨tomb, htomb, isTomb⟩ := hb2
  -- Record the request.
  obtain ⟨ok3, lock3, ⟨run3, hrun3, only3⟩, ⟨gone, hgone, isGone⟩, store3, intent3⟩ :=
    dispatch_step lock2 hrun2 only2 htomb isTomb orphan2
  refine CanReach.after ⟨_, ok3, rfl⟩ ?_
  generalize apply s2 (.dispatch r 0) = s3 at *
  -- The provider deletes.
  obtain ⟨ok4, absent4, lock4, runs4, blobs4⟩ :=
    delete_step (u := s3) (by rw [store3]; exact store2) intent3
  refine CanReach.after ⟨_, ok4, rfl⟩ ?_
  generalize apply s3 (.providerDelete p d w) = s4 at *
  -- Confirm.
  obtain ⟨ok5, lock5, ⟨run5, hrun5, only5⟩, blobs5⟩ :=
    confirm_step (u := s4) (lock4.trans lock3) (by rw [runs4]; exact hrun3) only3 absent4
  refine CanReach.after ⟨_, ok5, rfl⟩ ?_
  generalize apply s4 (.confirm r 0) = s5 at *
  -- Finalize.
  obtain ⟨ok6, none6, free6⟩ :=
    finalize_step (u := s5) lock5 hrun5 only5 (by rw [blobs5, blobs4]; exact hgone) isGone
  exact CanReach.after ⟨_, ok6, rfl⟩ (CanReach.now ⟨none6, free6⟩)

end Hub.Oci
