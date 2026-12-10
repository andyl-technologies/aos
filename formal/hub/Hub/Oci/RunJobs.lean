import Hub.Oci.RunExitActions

/-!
# A job's run holds the lock

The job of a delete action ends by one of three registry statements:
`confirm` (the owner's `complete`) or `giveUp` (an exhausted failure, a
lapse, an abandon), after the `dispatch` its first claim carries. The
registry allows all three only to the run that holds the collection lock.
So a job whose run does not hold the lock has no step that ends it.

`Hub.Oci.Registry.Reached.job_can_end` gave the exit of a job under the
hypothesis that its run holds the lock. This module removes the hypothesis:
in every reachable state of the composite, **the run of every job that has
not ended holds the lock** (`Reached.job_run_holds_lock`), so every job can
end from every reachable state (`Reached.job_can_always_end`), and a
registry whose lock is free has no unfinished job
(`Reached.unlocked_jobs_ended`).

## The rule that makes it true

The invariant needs one rule of the composite: the job row of an action is
created only once the action's run holds the lock
(`Hub.Oci.Registry.enqueueable`). An implementation inserts the job rows of
a run in the transaction of its apply, or later while the run is applying;
never at plan time.

Without the rule a job can be created for a run that is still planned. If
that run is then cancelled or expires, it never holds the lock, and its job
stays `pending` for ever: `Refine.Actions.orphan_never_ends`. The claim that
would start it carries `dispatch`, which the registry refuses to a run that
is not the lock's; so does the `giveUp` of an abandon; no other step is open
to a row nobody claimed.

## Why the lock stays with a job's run

`Refine.Actions.Bound` is the invariant on one job joined to the registry:
if the job has not ended, the lock is its run's. Only two registry
statements write the lock. `apply` takes it, and is refused while it is
held. `finalize` releases it, and is refused while any action of the run is
unfinished; the job's own action is unfinished while the job is, because
the registry's action is in the phase the job row projects to
(`Refine.Actions.Agree`). The job's own steps do not write the lock.

In the composite every job takes part in every transaction, as the actor of
its own step or as an observer, and either way it takes steps of its joined
machine. So the invariant of the joined machine is an invariant of the
composite, with the creation of the job row as the only other case.

## What backs the guard

The lock comparison of job creation is on the registry's state row, which
the apply and the finalize of a run write. The job insert and that
comparison are one transaction.

## Theorems

* `Refine.Actions.wire_lock`, `Refine.Actions.Bound.step`,
  `Refine.Actions.Bound.reach`: the lock stays with the run of an unfinished
  job, in the job's joined machine.
* `Refine.Actions.aborted_stays`: a cancelled run stays cancelled.
* `Refine.Actions.orphan_never_ends`: the job of a run that was cancelled
  before it was applied never leaves `pending`.
* `turn_bound`, `exec_bound`, `Reached.jobs_bound`: the invariant in the
  composite.
* `Reached.job_run_holds_lock`: the run of an unfinished job holds the lock.
* `Reached.job_run_applying`: and is `applying`.
* `Reached.job_can_always_end`: every unfinished job can end, from every
  reachable state.
* `Reached.unlocked_jobs_ended`: with the lock free, every job has ended.
-/

namespace Hub.Oci.Refine.Actions

variable {tm : Hub.Job.Timing} {s : State}

/-! ## One job joined to the registry -/

/-- The lock is the job's run's while the job has not ended. -/
def Bound (s : State) : Prop :=
  s.job.phase.terminal = false → s.wire.reg.lock = some s.run

/-- A step of another party leaves the lock with the run of an unfinished
job: an `apply` is refused while the lock is held, and the run's `finalize`
is refused while the job's action is unfinished. -/
theorem wire_lock (agree : Agree s) (live : s.job.phase.terminal = false)
    (held : s.wire.reg.lock = some s.run) {x : Wire.Event} (ok : Wire.Allowed s.wire x) :
    (Wire.apply s.wire x).reg.lock = some s.run := by
  have step : ∀ e, Oci.Allowed s.wire.reg e → (Oci.apply s.wire.reg e).lock = some s.run := by
    intro e allowed
    by_cases isApply : ∃ r now, e = .apply r now
    · obtain ⟨r, now, rfl⟩ := isApply
      have free := (guard_apply allowed).1
      rw [held] at free
      cases free
    · by_cases isFinalize : ∃ r, e = .finalize r
      · obtain ⟨r, rfl⟩ := isFinalize
        obtain ⟨lock, run, hr, done⟩ := guard_finalize allowed
        rw [held] at lock
        cases lock
        obtain ⟨run', a, hr', hi, phase⟩ := agree.action
        rw [hr] at hr'
        cases hr'
        have terminal := List.all_eq_true.mp done a (List.mem_of_getElem? hi)
        rw [phase, project_terminal, live] at terminal
        cases terminal
      · rw [lock_same (fun r now is => isApply ⟨r, now, is⟩) (fun r is => isFinalize ⟨r, is⟩)]
        exact held
  cases x with
  | gc e =>
    simp only [Wire.Allowed, Wire.guard, Bool.and_eq_true] at ok
    exact step e ok.1
  | send d p => exact held
  | lapse => exact held
  | land =>
    cases flying : s.wire.flight with
    | nil =>
      simp only [Wire.apply, flying]
      exact held
    | cons request rest =>
      obtain ⟨p, d⟩ := request
      simp only [Wire.apply, flying]
      exact step _ (Wire.landing_allowed s.wire.reg p d)

/-- **Every step keeps the lock with the run of an unfinished job.** -/
theorem Bound.step {t : State} (agree : Agree s) (bound : Bound s) (step : Step tm s t) :
    Bound t := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | wire x =>
    intro live
    exact wire_lock agree live (bound live) ok.1
  | own w =>
    intro live
    have before : s.job.phase.terminal = false := by
      by_cases crashed : ∃ worker, w = .crash worker
      · obtain ⟨worker, rfl⟩ := crashed
        rw [apply_quiet rfl] at live
        exact live
      · exact guard_live ok.1 fun worker is => crashed ⟨worker, is⟩
    have keys : (apply tm s (.own w)).run = s.run := by
      simp only [apply]
      split <;> rfl
    rw [keys]
    rcases own_refines ok with same | ⟨g, which, _, after⟩
    · rw [same]
      exact bound before
    · rw [after]
      show (Oci.apply s.wire.reg g).lock = some s.run
      rw [lock_same (by rcases which with rfl | rfl | rfl <;> (intro r now is; cases is))
        (by rcases which with rfl | rfl | rfl <;> (intro r is; cases is))]
      exact bound before

/-- The lock stays with the run of an unfinished job in every state the
job's joined machine reaches. -/
theorem Bound.reach {t : State} (run : Star (Step tm) s t) (agree : Agree s) (bound : Bound s) :
    Bound t :=
  (Star.invariant (inv := fun u => Agree u ∧ Bound u)
    (fun _ _ both st => ⟨both.1.step st, Bound.step both.1 both.2 st⟩) run ⟨agree, bound⟩).2

/-! ## A job created for a run that never applies -/

/-- **A cancelled run stays cancelled.** No registry step moves a run out of
`aborted`. -/
theorem aborted_stays {reg : Oci.State} (inv : Oci.Inv reg) {e : Oci.Event}
    (ok : Oci.Allowed reg e) {r : Nat} {run : Run} (hr : reg.runs r = some run)
    (aborted : run.phase = .aborted) :
    ∃ run', (Oci.apply reg e).runs r = some run' ∧ run'.phase = .aborted := by
  have kept : ∀ (r' : Nat) (new : Run), (r = r' → new.phase = .aborted) →
      ∃ run', (reg.runs.set r' new) r = some run' ∧ run'.phase = .aborted := by
    intro r' new same
    by_cases eq : r = r'
    · subst eq
      exact ⟨new, Map.set_same _ _ _, same rfl⟩
    · exact ⟨run, (Map.set_other _ _ eq).trans hr, aborted⟩
  have notApplying : ∀ old, reg.runs r = some old → old.phase = .applying → False := by
    intro old ho applying
    rw [hr] at ho
    cases ho
    rw [aborted] at applying
    cases applying
  cases e with
  | plan r' captured candidates targets retire expires =>
    simp only [Oci.Allowed, Oci.guard, Bool.and_eq_true, Option.isNone_iff_eq_none] at ok
    have absent := ok.1.1.2
    exact kept r' _ fun eq => by rw [← eq, hr] at absent; cases absent
  | planBlocked r' =>
    simp only [Oci.Allowed, Oci.guard, Option.isNone_iff_eq_none] at ok
    exact kept r' _ fun eq => by rw [← eq, hr] at ok; cases ok
  | apply r' now =>
    obtain ⟨_, _, old, hr', planned, _⟩ := guard_apply ok
    rw [apply_apply hr']
    exact kept r' _ fun eq => by
      subst eq
      rw [hr] at hr'
      cases hr'
      rw [aborted] at planned
      cases planned
  | abort r' =>
    simp only [Oci.apply]
    split
    · exact kept r' _ fun _ => rfl
    · exact ⟨run, hr, aborted⟩
  | expire r' now =>
    simp only [Oci.apply]
    split
    · exact kept r' _ fun _ => rfl
    · exact ⟨run, hr, aborted⟩
  | dispatch r' i =>
    simp only [Oci.apply]
    split
    · next old a hact =>
      obtain ⟨hr', _⟩ := State.action_eq.mp hact
      exact kept r' _ fun eq => by subst eq; rw [hr] at hr'; cases hr'; exact aborted
    · exact ⟨run, hr, aborted⟩
  | confirm r' i =>
    simp only [Oci.apply]
    split
    · next old a hact =>
      obtain ⟨hr', _⟩ := State.action_eq.mp hact
      exact kept r' _ fun eq => by subst eq; rw [hr] at hr'; cases hr'; exact aborted
    · exact ⟨run, hr, aborted⟩
  | giveUp r' i =>
    simp only [Oci.apply]
    split
    · next old a hact =>
      obtain ⟨hr', _⟩ := State.action_eq.mp hact
      exact kept r' _ fun eq => by subst eq; rw [hr] at hr'; cases hr'; exact aborted
    · exact ⟨run, hr, aborted⟩
  | finalize r' =>
    obtain ⟨lock, old, hr', _⟩ := guard_finalize ok
    obtain ⟨holder, hh, applying⟩ := inv.lock.locked r' lock
    rw [apply_finalize hr']
    exact kept r' _ fun eq => by
      subst eq
      exact (notApplying holder hh applying).elim
  | _ =>
    first
    | exact ⟨run, hr, aborted⟩
    | (simp only [Oci.apply]; split <;> exact ⟨run, hr, aborted⟩)

/-- A job nobody claimed whose run was cancelled before it was applied. -/
structure Orphan (s : State) : Prop where
  /-- The registry invariant. -/
  inv : Oci.Inv s.wire.reg
  /-- The job row was never claimed. -/
  pending : s.job.phase = .pending
  /-- The job's run is cancelled. -/
  aborted : ∃ run, s.wire.reg.runs s.run = some run ∧ run.phase = .aborted

/-- One step leaves an orphan an orphan. -/
theorem Orphan.step {t : State} (orphan : Orphan s) (step : Step tm s t) : Orphan t := by
  have inv' : Oci.Inv t.wire.reg := Wire.Inv.wire (refines step) orphan.inv
  obtain ⟨run, hr, aborted⟩ := orphan.aborted
  have refused : s.wire.reg.lock ≠ some s.run := by
    intro held
    obtain ⟨holder, hh, applying⟩ := orphan.inv.lock.locked s.run held
    rw [hr] at hh
    cases hh
    rw [aborted] at applying
    cases applying
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | wire x =>
    refine ⟨inv', orphan.pending, ?_⟩
    show ∃ run', (Wire.apply s.wire x).reg.runs s.run = some run' ∧ run'.phase = .aborted
    cases x with
    | gc e =>
      have allowed := ok.1
      simp only [Wire.Allowed, Wire.guard, Bool.and_eq_true] at allowed
      exact aborted_stays orphan.inv allowed.1 hr aborted
    | send d p => exact ⟨run, hr, aborted⟩
    | lapse => exact ⟨run, hr, aborted⟩
    | land =>
      cases flying : s.wire.flight with
      | nil =>
        simp only [Wire.apply, flying]
        exact ⟨run, hr, aborted⟩
      | cons request rest =>
        obtain ⟨p, d⟩ := request
        simp only [Wire.apply, flying]
        exact aborted_stays orphan.inv (Wire.landing_allowed s.wire.reg p d) hr aborted
  | own w =>
    obtain ⟨guarded, runs⟩ := ok
    obtain ⟨after, ran⟩ := Option.isSome_iff_exists.mp runs
    have needsLock : ∀ g, (g = Oci.Event.dispatch s.run s.index ∨ g = .giveUp s.run s.index) →
        emit tm s w = [.gc g] → False := by
      intro g which emits
      rw [emits] at ran
      obtain ⟨allowed, _⟩ := run_one ran
      rcases which with rfl | rfl
      · exact refused (guard_dispatch allowed).1
      · simp only [Oci.Allowed, Oci.guard, Bool.and_eq_true, beq_iff_eq] at allowed
        exact refused allowed.1
    cases w with
    | claim worker now =>
      exact (needsLock _ (.inl rfl) (by simp [emit, orphan.pending])).elim
    | abandon now => exact (needsLock _ (.inr rfl) rfl).elim
    | heartbeat claim now => simp [rowGuard, Hub.Job.owned, orphan.pending] at guarded
    | complete claim now => simp [rowGuard, Hub.Job.owned, orphan.pending] at guarded
    | fail claim now => simp [rowGuard, Hub.Job.owned, orphan.pending] at guarded
    | lapse now => simp [rowGuard, Hub.Job.lapsedOut, orphan.pending] at guarded
    | crash worker =>
      rw [apply_quiet rfl]
      exact ⟨orphan.inv, orphan.pending, run, hr, aborted⟩

/-- **The job of a run that was cancelled before it was applied never
ends.** Whatever the workers, the sweeper, an operator, and every other
party of the registry do, the job row stays `pending`: the claim that would
start it and the abandon that would end it both carry a statement the
registry allows only to the run that holds the lock, and a cancelled run
never holds it. This is why the job row is created only for a run that
holds the lock. -/
theorem orphan_never_ends {t : State} (orphan : Orphan s) (run : Star (Step tm) s t) :
    t.job.phase = .pending :=
  (Star.invariant (inv := Orphan) (fun _ _ o st => o.step st) run orphan).pending

end Hub.Oci.Refine.Actions

namespace Hub.Oci.Registry

open Hub.Oci

variable {tm : Timing} {w w' : World}

/-! ## The composite -/

/-- A transaction keeps the lock with the run of every unfinished job: each
job takes part in it by steps of its own joined machine. -/
theorem turn_bound {c c' : State} {xs : List Wire.Event} {cast : Cast tm} (good : Good c)
    (bound : ∀ a ∈ c.jobs, Refine.Actions.Bound a) (done : turn tm c xs cast = some c') :
    ∀ b ∈ c'.jobs, Refine.Actions.Bound b := by
  intro b hb
  have each := (turn_parts done).2.2
  obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hb
  have inside : j < c.jobs.length := by
    rw [← Watcher.each_length _ 0 _ _ each]
    exact (List.getElem?_eq_some_iff.mp hj).1
  have ha : c.jobs[j]? = some c.jobs[j] := List.getElem?_eq_getElem inside
  obtain ⟨b', hb', part⟩ := Watcher.each_get _ 0 _ _ each j _ ha
  rw [hj] at hb'
  cases hb'
  have member := List.mem_of_getElem? ha
  exact Refine.Actions.Bound.reach (Machine.Acts.star _ (Watcher.part_sound _ part))
    (good.jobs _ member).2 (bound _ member)

/-- **Every transaction keeps the lock with the run of every unfinished
job.** The creation of a job row is the one transaction that adds a job,
and it is accepted only while the action's run holds the lock. -/
theorem exec_bound {l : Label} (good : Good w.core)
    (bound : ∀ a ∈ w.core.jobs, Refine.Actions.Bound a) (done : exec tm w l = some w') :
    ∀ a ∈ w'.core.jobs, Refine.Actions.Bound a := by
  have viaTurn : ∀ {xs : List Wire.Event} {cast : Cast tm},
      (turn tm w.core xs cast).map (fun c => ({ w with core := c } : World)) = some w' →
      ∀ a ∈ w'.core.jobs, Refine.Actions.Bound a := by
    intro xs cast h
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp h
    exact turn_bound good bound ran
  cases l with
  | open_ id digest placement children expires =>
    simp only [exec] at done
    split at done
    case isFalse => cases done
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    exact (turn_bound good bound ran : ∀ b ∈ c.jobs, Refine.Actions.Bound b)
  | session k e now =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | send k =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | tag e now => exact viaTurn done
  | purge e =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | build k e =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | planRepair expires actions =>
    simp only [exec] at done
    split at done
    · cases done
      exact bound
    · cases done
  | repair k e =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | enqueue r i payload =>
    simp only [exec] at done
    split at done
    case isFalse => cases done
    next ok =>
    cases done
    simp only [enqueueable, Bool.and_eq_true, beq_iff_eq] at ok
    intro a ha
    rcases List.mem_append.mp ha with old | new
    · exact bound a old
    · rw [List.mem_singleton.mp new]
      exact fun _ => ok.1.1
  | job k wk =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | finalize r => exact viaTurn done
  | registry x =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    exact turn_bound good bound ran

variable {placements : List Nat} {limit : Nat}

/-- The lock is with the run of every unfinished job, in every state
reachable from the empty registry. -/
theorem Reached.jobs_bound (reached : Reached tm placements limit w) :
    ∀ a ∈ w.core.jobs, Refine.Actions.Bound a := by
  have both : Good w.core ∧ ∀ a ∈ w.core.jobs, Refine.Actions.Bound a :=
    Star.invariant
      (inv := fun u : World => Good u.core ∧ ∀ a ∈ u.core.jobs, Refine.Actions.Bound a)
      (fun _ _ both st =>
        let ⟨_, done⟩ := st
        ⟨exec_good both.1 done, exec_bound both.1 both.2 done⟩)
      reached ⟨Good.initial placements limit, by intro a h; cases h⟩
  exact both.2

/-- **The run of every job that has not ended holds the collection lock**,
in every state reachable from the empty registry. There is no job left
behind by a run that lost the lock, completed, or was cancelled. -/
theorem Reached.job_run_holds_lock (reached : Reached tm placements limit w) {k : Nat}
    {j : Refine.Actions.State} (found : w.core.jobs[k]? = some j)
    (open_ : j.job.phase.terminal = false) : w.core.wire.reg.lock = some j.run := by
  have member := List.mem_of_getElem? found
  rw [← (reached.good.jobs j member).1]
  exact reached.jobs_bound j member open_

/-- The run of every job that has not ended is `applying`. -/
theorem Reached.job_run_applying (reached : Reached tm placements limit w) {k : Nat}
    {j : Refine.Actions.State} (found : w.core.jobs[k]? = some j)
    (open_ : j.job.phase.terminal = false) :
    ∃ run, w.core.wire.reg.runs j.run = some run ∧ run.phase = .applying :=
  lock_has_live_run reached.good.inv (reached.job_run_holds_lock found open_)

/-- **Every job that has not ended can end, from every reachable state of
the composite.** No hypothesis on the lock is needed: its run holds it. -/
theorem Reached.job_can_always_end (reached : Reached tm placements limit w) {k : Nat}
    {j : Refine.Actions.State} (found : w.core.jobs[k]? = some j)
    (open_ : j.job.phase.terminal = false) :
    CanReach (Run tm) (fun w' => ∃ b, w'.core.jobs[k]? = some b ∧ b.job.phase.terminal = true)
      w :=
  reached.job_can_end found (reached.job_run_holds_lock found open_) open_

/-- **With the collection lock free, every job has ended.** A registry that
no run is applying has no delete work outstanding. -/
theorem Reached.unlocked_jobs_ended (reached : Reached tm placements limit w)
    (free : w.core.wire.reg.lock = none) :
    ∀ j ∈ w.core.jobs, j.job.phase.terminal = true := by
  intro j member
  cases ended : j.job.phase.terminal with
  | true => rfl
  | false =>
    obtain ⟨k, found⟩ := List.mem_iff_getElem?.mp member
    have held := reached.job_run_holds_lock found ended
    rw [free] at held
    cases held

end Hub.Oci.Registry
