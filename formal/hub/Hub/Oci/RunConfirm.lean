import Hub.Oci.Confirm
import Hub.Oci.RunExitActions
import Hub.Oci.RunCollect

/-!
# The confirming path, in the composite

`Hub.Oci.Registry.Reached.applying_run_can_complete` is the exit of a
collection run that always exists: every open action is given up, by its
job where it has one, and the run is finalized. It asks nothing of the
provider and nothing of the plan, and it leaves the objects of the given-up
actions behind as the run's recorded leak.

This module lifts the other exit, the one a healthy run takes
(`Hub.Oci.Orderly.confirms`), to the composite: every action's delete
request is recorded, the provider acts on it, the confirmation is recorded,
and the finalize removes rows whose objects are gone. The run ends
`complete` with every action `confirmed`, no object left at any action's
placement, and no leak.

## Who takes each statement

* `dispatch` of an action that has a job is carried by the first claim of
  the job row; `confirm` is carried by the owner's `complete`. A job row in
  `retry` is first claimed again, which writes only the job row. The other
  mechanisms observe the statement (`job_turn`).
* `dispatch` and `confirm` of an action with no job row are registry
  statements no mechanism owns.
* The provider's delete is a registry statement no mechanism owns.
* The finalize is the ledger's transaction
  (`Hub.Oci.Registry.finalize_one`).

## What the path needs

Two conditions, both necessary.

* The run is **orderly** (`Hub.Oci.Orderly`): no action was given up, no
  write landed on a target after the plan, and the plan lists a manifest
  before what it names. `Hub.Oci.dead_never_confirmed` and
  `Hub.Oci.stale_target_unconfirmable` show what happens otherwise.
* Every job of the run is **staffed** (`Staffed`): a job that has not ended
  is claimed, or can still be claimed at some reading. A job whose claims
  are used up can only lapse, which records the action dead. A worker that
  keeps running is exactly a job that can be claimed again.

Neither is an invariant of reachable states, and neither should be: a
planner may plan badly, a write may land late, and an operator may abandon
an action. In those states the give-up exit still exists, with no
hypothesis. A job never claimed is staffed under any valid timing
(`fresh_job_staffed`), and a collector's run is orderly
(`Hub.Oci.Sweeping.orderly`), so the conditions hold of every run started by
the collector and worked by a job per action.

## Theorems

* `Staffed.carry`: staffing survives a transaction that keeps every job row
  or leaves it claimed or ended.
* `fresh_job_staffed`: a job row never claimed can be claimed.
* `unowned_step`: a statement nobody owns is a transaction that changes no
  job row.
* `job_turn`: a job step carrying `dispatch` or `confirm` of its own action,
  or nothing, is a transaction of the composite.
* `job_agrees`: a job's row projects to the phase of its action.
* `jobs_after`: after a job's transaction every other job row is as it was.
* `jobless_other`: a statement naming an action with no job row is outside
  every job's footprint.
* `Stage.live`: the registry exists while a run holds the lock.
* `Stage.delete`, `Stage.dispatch`, `Stage.confirm_claimed`,
  `Stage.confirm`, `Stage.finalize`: the statements of the confirming path,
  one transaction each.
* `Stage.confirms`: the path, by the number of unfinished actions.
* `Reached.run_can_confirm`: an orderly, staffed run can complete with
  every action confirmed, from every reachable state.
-/

namespace Hub.Oci.Registry

open Hub.Oci

variable {tm : Timing} {placements : List Nat} {limit : Nat} {w : World} {r : Nat}
  {run : Oci.Run}

/-! ## Staffed jobs -/

/-- Every job of run `r` that has not ended has a worker or can get one: it
is claimed, or it can be claimed at some reading. A job with no claims left
is not staffed; it can only lapse, which records its action dead. -/
def Staffed (tm : Timing) (r : Nat) (w : World) : Prop :=
  ∀ j ∈ w.core.jobs, j.run = r → j.job.phase.terminal = false →
    (∃ owner expires, j.job.phase = .claimed owner expires) ∨
      ∃ now, Hub.Job.claimable tm.job now j.job = true

/-- Staffing survives a change after which every job has the row and the run
of a job that was there before, or has ended, or is claimed. -/
theorem Staffed.carry {w' : World} (staffed : Staffed tm r w)
    (each : ∀ b ∈ w'.core.jobs,
      (∃ a ∈ w.core.jobs, b.job = a.job ∧ b.run = a.run) ∨ b.job.phase.terminal = true ∨
        ∃ owner expires, b.job.phase = .claimed owner expires) :
    Staffed tm r w' := by
  intro b hb mine live
  rcases each b hb with ⟨a, ha, job, sameRun⟩ | ended | claimed
  · rw [job]
    exact staffed a ha (sameRun.symm.trans mine) (by rw [← job]; exact live)
  · rw [ended] at live
    cases live
  · exact .inl claimed

/-- A job row never claimed can be claimed at any reading, under a timing
that allows at least one claim. -/
theorem fresh_job_staffed (wire : Wire.State) (run index : Nat) (payload : Oci.Actions.Target)
    (claims : 0 < tm.job.maxClaims) (now : Nat) :
    Hub.Job.claimable tm.job now (Refine.Actions.State.initial wire run index payload).job =
      true := by
  simp [Hub.Job.claimable, Refine.Actions.State.initial, claims]

/-! ## One transaction -/

/-- **A statement nobody owns is a transaction of the composite**: the
registry takes the step and no job row changes. -/
theorem unowned_step (good : Good w.core) {e : Oci.Event} (un : Unowned w.core (.gc e))
    (ledger : Refine.Quota.foreign (.gc e) = true) :
    ∃ w', Run tm w w' ∧ w'.core.wire.reg = Oci.apply w.core.wire.reg e ∧
      w'.core.jobs = w.core.jobs.map fun a => Refine.Actions.apply tm.job a (.wire (.gc e)) :=
  ⟨_, ⟨_, registry_runs (tm := tm) good un ledger⟩, rfl, rfl⟩

/-- **A job step that carries the `dispatch` or the `confirm` of its own
action, or no statement, is a transaction of the composite** while the
registry exists. The job takes its step and every other mechanism observes
the statement. -/
theorem job_turn (good : Good w.core) (tied : Tied w)
    (live : w.core.purge.loc.phase ≠ .committed) {k : Nat} {j : Refine.Actions.State}
    {wk : Refine.Actions.Work} (found : w.core.jobs[k]? = some j)
    (ok : Refine.Actions.Allowed tm.job j (.own wk))
    (kinds : ∀ x ∈ Refine.Actions.emit tm.job j wk,
      x = .gc (.dispatch j.run j.index) ∨ x = .gc (.confirm j.run j.index)) :
    ∃ w', Run tm w w' ∧
      Wire.run w.core.wire (Refine.Actions.emit tm.job j wk) = some w'.core.wire ∧
      w'.core.jobs =
        (w.core.jobs.map ((Frame.Actions.observer tm.job).afters
          (Refine.Actions.emit tm.job j wk))).set k
          (Refine.Actions.apply tm.job j (.own wk)) := by
  obtain ⟨shared, _⟩ := good.jobs j (List.mem_of_getElem? found)
  obtain ⟨_, runs⟩ := id ok
  obtain ⟨after, ran⟩ := Option.isSome_iff_exists.mp runs
  rw [shared] at ran
  have done := turn_job (tm := tm) good found ok rfl ran
    (fun a _ x hx => by
      rcases kinds x hx with rfl | rfl
      · exact Frame.Upload.outside_dispatch _ a _ _
      · exact Frame.Upload.outside_confirm _ a _ _)
    (fun x hx => by
      rcases kinds x hx with rfl | rfl
      · exact Frame.Manifest.outside_dispatch _ _ _
      · exact Frame.Manifest.outside_confirm _ _ _)
    (fun x hx => by
      rcases kinds x hx with rfl | rfl
      · exact Frame.Quota.outside_dispatch _ _ _
      · exact Frame.Quota.outside_confirm _ _ _)
    (fun x hx => Frame.Purge.outside_live _ live x
      (by intro op is; rcases kinds x hx with rfl | rfl <;> cases is)
      (by intro op is; rcases kinds x hx with rfl | rfl <;> cases is))
    (fun n a hn ne x hx => by
      have other : j.run ≠ a.run ∨ j.index ≠ a.index := by
        by_cases sameRun : j.run = a.run
        · by_cases sameIndex : j.index = a.index
          · exact absurd (tied.jobs n k a j hn found (by rw [sameRun, sameIndex])) ne
          · exact .inr sameIndex
        · exact .inl sameRun
      rcases kinds x hx with rfl | rfl
      · exact Frame.Actions.outside_dispatch _ a _ _ other
      · exact Frame.Actions.outside_confirm _ a _ _ other)
  exact ⟨_, ⟨_, exec_job_of_turn found done⟩, ran, rfl⟩

/-- A job in the composite holds the composite's registry, and its row
projects to the phase of its action. -/
theorem job_agrees (good : Good w.core) {k : Nat} {j : Refine.Actions.State}
    (found : w.core.jobs[k]? = some j) {a : Action}
    (hr : w.core.wire.reg.runs j.run = some run) (hi : run.actions[j.index]? = some a) :
    j.wire = w.core.wire ∧ Refine.Actions.Agree j ∧
      a.phase = Refine.Actions.project j.job.phase := by
  obtain ⟨shared, agree⟩ := good.jobs j (List.mem_of_getElem? found)
  obtain ⟨run', a', hr', hi', phase⟩ := agree.action
  rw [shared, hr] at hr'
  cases hr'
  rw [hi] at hi'
  cases hi'
  exact ⟨shared, agree, phase⟩

/-- Every job after a job's transaction has the row and the run of a job
that was there before, or is the job that acted. -/
theorem jobs_after {jobs : List Refine.Actions.State} {xs : List Wire.Event} {k : Nat}
    {b c : Refine.Actions.State}
    (hc : c ∈ (jobs.map ((Frame.Actions.observer tm.job).afters xs)).set k b) :
    (∃ a ∈ jobs, c.job = a.job ∧ c.run = a.run) ∨ c = b := by
  rcases List.mem_or_eq_of_mem_set hc with old | new
  · obtain ⟨a, ha, rfl⟩ := List.mem_map.mp old
    exact .inl ⟨a, ha, (Frame.Actions.rows tm.job xs a).1, (Frame.Actions.rows tm.job xs a).2.1⟩
  · exact .inr new

/-! ## The stages of the path -/

/-- What the confirming path keeps between transactions: the world is
reachable, the run that holds the lock is orderly, and its jobs are
staffed. -/
structure Stage (tm : Timing) (placements : List Nat) (limit r : Nat) (run : Oci.Run)
    (w : World) : Prop where
  /-- The world is reachable from the empty registry. -/
  reached : Reached tm placements limit w
  /-- The run holds the lock and can confirm every action. -/
  orderly : Orderly r w.core.wire.reg run
  /-- Every job of the run that has not ended has a worker or can get one. -/
  staffed : Staffed tm r w

/-- The registry exists at every stage: a run holds the lock. -/
theorem Stage.live (st : Stage tm placements limit r run w) :
    w.core.purge.loc.phase ≠ .committed :=
  st.reached.locked_not_committed st.orderly.lock

/-- **The provider's delete of a `sent` action** is a transaction of the
composite; afterwards the object is absent. -/
theorem Stage.delete (st : Stage tm placements limit r run w) {i : Nat} {a : Action}
    (hi : run.actions[i]? = some a) (sent : a.phase = .sent) :
    ∃ w', Run tm w w' ∧ Stage tm placements limit r run w' ∧
      w'.core.wire.reg.store a.placement a.digest = none := by
  obtain ⟨ok, h1, gone⟩ := st.orderly.delete hi sent
  have guarded : Oci.guard w.core.wire.reg (.providerDelete a.placement a.digest a.version) =
      true := ok
  have un : Unowned w.core (.gc (.providerDelete a.placement a.digest a.version)) :=
    ⟨by show (_ && _) = true; rw [guarded]; rfl, fun _ _ => rfl, rfl, rfl, fun _ _ => rfl⟩
  obtain ⟨w', step, reg, jobs⟩ := unowned_step (tm := tm) st.reached.good un rfl
  refine ⟨w', step, ⟨Star.tail st.reached step, by rw [reg]; exact h1, st.staffed.carry ?_⟩,
    by rw [reg]; exact gone⟩
  intro b hb
  rw [jobs] at hb
  obtain ⟨c, hc, rfl⟩ := List.mem_map.mp hb
  exact .inl ⟨c, hc, rfl, rfl⟩

/-- Whether an action has a job row. -/
def HasJob (w : World) (r i : Nat) : Prop :=
  ∃ (k : Nat) (j : Refine.Actions.State), w.core.jobs[k]? = some j ∧ j.run = r ∧ j.index = i

/-- A statement naming an action with no job row is outside every job's
footprint. -/
theorem jobless_other {i : Nat} (none_ : ¬ HasJob w r i) {b : Refine.Actions.State}
    (hb : b ∈ w.core.jobs) : r ≠ b.run ∨ i ≠ b.index := by
  obtain ⟨n, hn⟩ := List.mem_iff_getElem?.mp hb
  by_cases sameRun : r = b.run
  · by_cases sameIndex : i = b.index
    · exact absurd ⟨n, b, hn, sameRun.symm, sameIndex.symm⟩ none_
    · exact .inr sameIndex
  · exact .inl sameRun

/-- **The delete request of a waiting action is recorded** in one
transaction, once no earlier action is waiting: by the first claim of the
action's job if it has one, and as a statement nobody owns if it has none. -/
theorem Stage.dispatch (st : Stage tm placements limit r run w) {i : Nat} {a : Action}
    (hi : run.actions[i]? = some a) (waiting : a.phase = .waiting)
    (first : ∀ (j : Nat) (b : Action), j < i → run.actions[j]? = some b → b.phase ≠ .waiting) :
    ∃ w', Run tm w w' ∧ Stage tm placements limit r (run.setPhase i a .sent) w' := by
  obtain ⟨ok, h1⟩ := st.orderly.dispatch hi waiting first
  have good := st.reached.good
  have live := st.live
  by_cases owned : HasJob w r i
  · obtain ⟨k, j, found, rfl, rfl⟩ := owned
    obtain ⟨shared, _, projected⟩ := job_agrees good found st.orderly.found hi
    rw [waiting] at projected
    have open_ : j.job.phase.terminal = false := by
      rw [← Refine.Actions.project_terminal, ← projected]
      rfl
    have claimable : ∃ now, Hub.Job.claimable tm.job now j.job = true := by
      rcases st.staffed j (List.mem_of_getElem? found) rfl open_ with ⟨o, e, claimed⟩ | can
      · simp [Refine.Actions.project, claimed] at projected
      · exact can
    obtain ⟨now, claimable⟩ := claimable
    have pending : j.job.phase = .pending := by
      cases phase : j.job.phase with
      | pending => rfl
      | blocked => simp [Hub.Job.claimable, phase] at claimable
      | claimed o e => simp [Refine.Actions.project, phase] at projected
      | retry due => simp [Refine.Actions.project, phase] at projected
      | succeeded result => simp [Refine.Actions.project, phase] at projected
      | dead reason => simp [Refine.Actions.project, phase] at projected
    have emits : Refine.Actions.emit tm.job j (.claim 0 now) =
        [.gc (.dispatch j.run j.index)] := by
      simp [Refine.Actions.emit, pending]
    have allowed : Oci.Allowed j.wire.reg (.dispatch j.run j.index) := by
      rw [shared]
      exact ok
    have okJob : Refine.Actions.Allowed tm.job j (.own (.claim 0 now)) :=
      ⟨claimable, by rw [emits, Refine.Actions.run_one_ok allowed rfl]; rfl⟩
    obtain ⟨w', step, ran, jobs⟩ := job_turn (tm := tm) good st.reached.tied live found okJob
      (fun x hx => by rw [emits] at hx; exact .inl (List.mem_singleton.mp hx))
    rw [emits] at ran
    obtain ⟨_, wire⟩ := Refine.Actions.run_one ran
    have reg : w'.core.wire.reg = Oci.apply w.core.wire.reg (.dispatch j.run j.index) := by
      rw [wire]
    refine ⟨w', step, ⟨Star.tail st.reached step, by rw [reg]; exact h1, st.staffed.carry ?_⟩⟩
    intro b hb
    rw [jobs] at hb
    rcases jobs_after hb with old | rfl
    · exact .inl old
    · refine .inr (.inr ⟨0, now + tm.job.lease, ?_⟩)
      rw [Refine.Actions.apply_statement emits allowed rfl]
      simp [Refine.Actions.rowAfter, Hub.Job.claimRow, claimable]
  · have guarded : Oci.guard w.core.wire.reg (.dispatch r i) = true := ok
    have observes : (w.core.purge.loc.phase != .committed) = true := by simp [live]
    have un : Unowned w.core (.gc (.dispatch r i)) :=
      ⟨by show (_ && _) = true; rw [guarded]; rfl, fun _ _ => rfl, rfl, observes,
        fun b hb => Frame.Actions.outside_dispatch tm.job b r i (jobless_other owned hb)⟩
    obtain ⟨w', step, reg, jobs⟩ := unowned_step (tm := tm) good un rfl
    refine ⟨w', step, ⟨Star.tail st.reached step, by rw [reg]; exact h1, st.staffed.carry ?_⟩⟩
    intro b hb
    rw [jobs] at hb
    obtain ⟨c, hc, rfl⟩ := List.mem_map.mp hb
    exact .inl ⟨c, hc, rfl, rfl⟩

/-- **The owner of a claimed job records the confirmation** of its `sent`
action once the object is absent: one transaction, after which the job has
ended. -/
theorem Stage.confirm_claimed (st : Stage tm placements limit r run w) {i : Nat} {a : Action}
    (hi : run.actions[i]? = some a) (sent : a.phase = .sent)
    (gone : w.core.wire.reg.store a.placement a.digest = none) {k : Nat}
    {j : Refine.Actions.State} (found : w.core.jobs[k]? = some j) (mine : j.run = r)
    (at_ : j.index = i) {owner expires : Nat} (claimed : j.job.phase = .claimed owner expires) :
    ∃ w', Run tm w w' ∧ Stage tm placements limit r (run.setPhase i a .confirmed) w' := by
  subst mine
  subst at_
  obtain ⟨_, h2⟩ := st.orderly.confirm hi sent gone
  have good := st.reached.good
  obtain ⟨shared, agree, _⟩ := job_agrees good found st.orderly.found hi
  have held : j.wire.reg.lock = some j.run := by
    rw [shared]
    exact st.orderly.lock
  have owned : Hub.Job.owned j.job.claims j.job = true := by simp [Hub.Job.owned, claimed]
  have absent : ∀ run' a', j.wire.reg.action j.run j.index = some (run', a') →
      j.wire.reg.store a'.placement a'.digest = none := by
    intro run' a' ha'
    rw [shared] at ha' ⊢
    obtain ⟨hr', hi'⟩ := State.action_eq.mp ha'
    rw [st.orderly.found] at hr'
    cases hr'
    rw [hi] at hi'
    cases hi'
    exact gone
  have okJob : Refine.Actions.Allowed tm.job j (.own (.complete j.job.claims 0)) :=
    Refine.Actions.complete_allowed agree held owned absent
  obtain ⟨w', step, ran, jobs⟩ := job_turn (tm := tm) good st.reached.tied st.live found okJob
    (fun x hx => .inr (List.mem_singleton.mp hx))
  have emits : Refine.Actions.emit tm.job j (.complete j.job.claims 0) =
      [.gc (.confirm j.run j.index)] := rfl
  rw [emits] at ran
  obtain ⟨allowed, wire⟩ := Refine.Actions.run_one ran
  have reg : w'.core.wire.reg = Oci.apply w.core.wire.reg (.confirm j.run j.index) := by
    rw [wire]
  refine ⟨w', step, ⟨Star.tail st.reached step, by rw [reg]; exact h2, st.staffed.carry ?_⟩⟩
  intro b hb
  rw [jobs] at hb
  rcases jobs_after hb with old | rfl
  · exact .inl old
  · refine .inr (.inl ?_)
    have allowed' : Oci.Allowed j.wire.reg (.confirm j.run j.index) := by
      rw [shared]
      exact allowed
    rw [Refine.Actions.apply_statement emits allowed' rfl]
    simp [Refine.Actions.rowAfter, Hub.Job.completeRow, owned, Hub.Job.Phase.terminal]

/-- **The confirmation of a `sent` action whose object is absent is
recorded**: by the owner of the action's job, after a quiet claim if the job
was waiting to be retried, and as a statement nobody owns if the action has
no job. -/
theorem Stage.confirm (st : Stage tm placements limit r run w) {i : Nat} {a : Action}
    (hi : run.actions[i]? = some a) (sent : a.phase = .sent)
    (gone : w.core.wire.reg.store a.placement a.digest = none) :
    ∃ w', Star (Run tm) w w' ∧
      Stage tm placements limit r (run.setPhase i a .confirmed) w' := by
  have good := st.reached.good
  have live := st.live
  by_cases owned : HasJob w r i
  · obtain ⟨k, j, found, mine, at_⟩ := owned
    have hr : w.core.wire.reg.runs j.run = some run := by
      rw [mine]
      exact st.orderly.found
    have hi' : run.actions[j.index]? = some a := by
      rw [at_]
      exact hi
    obtain ⟨_, _, projected⟩ := job_agrees good found hr hi'
    rw [sent] at projected
    cases phase : j.job.phase with
    | claimed owner expires =>
      obtain ⟨w', step, st'⟩ := st.confirm_claimed hi sent gone found mine at_ phase
      exact ⟨w', .single step, st'⟩
    | retry due =>
      have open_ : j.job.phase.terminal = false := by
        rw [phase]
        rfl
      have claimable : ∃ now, Hub.Job.claimable tm.job now j.job = true := by
        rcases st.staffed j (List.mem_of_getElem? found) mine open_ with ⟨o, e, claimed⟩ | can
        · rw [phase] at claimed
          cases claimed
        · exact can
      obtain ⟨now, claimable⟩ := claimable
      have quiet : Refine.Actions.emit tm.job j (.claim 0 now) = [] := by
        simp [Refine.Actions.emit, phase]
      have okJob : Refine.Actions.Allowed tm.job j (.own (.claim 0 now)) :=
        Refine.Actions.quiet_allowed claimable quiet
      obtain ⟨w1, step1, ran, jobs⟩ := job_turn (tm := tm) good st.reached.tied live found okJob
        (fun x hx => by rw [quiet] at hx; cases hx)
      rw [quiet] at ran jobs
      simp only [Wire.run, Option.some.injEq] at ran
      have after : Refine.Actions.apply tm.job j (.own (.claim 0 now)) =
          { j with job := Hub.Job.claimRow tm.job 0 now j.job } :=
        Refine.Actions.apply_quiet quiet
      rw [after] at jobs
      have st1 : Stage tm placements limit r run w1 := by
        refine ⟨Star.tail st.reached step1, by rw [← ran]; exact st.orderly,
          st.staffed.carry ?_⟩
        intro b hb
        rw [jobs] at hb
        rcases jobs_after hb with old | rfl
        · exact .inl old
        · refine .inr (.inr ⟨0, now + tm.job.lease, ?_⟩)
          simp [Hub.Job.claimRow, claimable]
      have found1 : w1.core.jobs[k]? =
          some { j with job := Hub.Job.claimRow tm.job 0 now j.job } := by
        rw [jobs]
        refine List.getElem?_set_self ?_
        rw [List.length_map]
        exact (List.getElem?_eq_some_iff.mp found).1
      have phase1 : (Hub.Job.claimRow tm.job 0 now j.job).phase =
          .claimed 0 (now + tm.job.lease) := by
        simp [Hub.Job.claimRow, claimable]
      obtain ⟨w', step2, st'⟩ := st1.confirm_claimed hi sent (by rw [← ran]; exact gone) found1
        mine at_ phase1
      exact ⟨w', Star.head step1 (.single step2), st'⟩
    | pending => simp [Refine.Actions.project, phase] at projected
    | blocked => simp [Refine.Actions.project, phase] at projected
    | succeeded result => simp [Refine.Actions.project, phase] at projected
    | dead reason => simp [Refine.Actions.project, phase] at projected
  · obtain ⟨ok, h2⟩ := st.orderly.confirm hi sent gone
    have guarded : Oci.guard w.core.wire.reg (.confirm r i) = true := ok
    have observes : (w.core.purge.loc.phase != .committed) = true := by simp [live]
    have un : Unowned w.core (.gc (.confirm r i)) :=
      ⟨by show (_ && _) = true; rw [guarded]; rfl, fun _ _ => rfl, rfl, observes,
        fun b hb => Frame.Actions.outside_confirm tm.job b r i (jobless_other owned hb)⟩
    obtain ⟨w', step, reg, jobs⟩ := unowned_step (tm := tm) good un rfl
    refine ⟨w', .single step,
      ⟨Star.tail st.reached step, by rw [reg]; exact h2, st.staffed.carry ?_⟩⟩
    intro b hb
    rw [jobs] at hb
    obtain ⟨c, hc, rfl⟩ := List.mem_map.mp hb
    exact .inl ⟨c, hc, rfl, rfl⟩

/-- **The finalize of a run with every action confirmed** is the ledger's
transaction; afterwards the run is complete, the lock is free, and nothing
of the run's is left. -/
theorem Stage.finalize (st : Stage tm placements limit r run w)
    (zero : pending run.actions = 0) :
    ∃ w', Run tm w w' ∧ Confirmed r w'.core.wire.reg := by
  obtain ⟨_, ended⟩ := st.orderly.last zero
  obtain ⟨w', step, reg⟩ := finalize_one (tm := tm) st.reached.good st.live st.orderly.lock
    st.orderly.found zero
  exact ⟨w', step, by rw [reg]; exact ended⟩

/-! ## The path -/

/-- The confirming path in the composite, by the number of unfinished
actions. -/
theorem Stage.confirms (r : Nat) :
    ∀ (n : Nat) (w : World) (run : Oci.Run), Stage tm placements limit r run w →
      pending run.actions = n → CanReach (Run tm) (fun w' => Confirmed r w'.core.wire.reg) w := by
  intro n
  induction n using Nat.strongRecOn with
  | _ n ih =>
    intro w run st count
    by_cases done : n = 0
    · obtain ⟨w', step, ended⟩ := st.finalize (count.trans done)
      exact CanReach.after step (CanReach.now ended)
    · obtain ⟨i, a, hi, live, before⟩ := first_unconfirmed run.actions (by omega)
        (fun a ha => by
          obtain ⟨i, hi⟩ := List.getElem?_of_mem ha
          exact st.orderly.alive i a hi)
      cases phase : a.phase with
      | waiting =>
        have first : ∀ (j : Nat) (b : Action), j < i → run.actions[j]? = some b →
            b.phase ≠ .waiting := by
          intro j b lt hj bw
          rw [before j b lt hj] at bw
          cases bw
        obtain ⟨w1, step1, st1⟩ := st.dispatch hi phase first
        have hi1 : (run.setPhase i a .sent).actions[i]? = some { a with phase := .sent } :=
          set_get_self run.actions i a _ hi
        obtain ⟨w2, step2, st2, gone⟩ := st1.delete hi1 rfl
        obtain ⟨w3, star3, st3⟩ := st2.confirm hi1 rfl gone
        have fewer : pending ((run.setPhase i a .sent).setPhase i { a with phase := .sent }
            .confirmed).actions < n := by
          have lower : pending ((run.actions.set i { a with phase := .sent }).set i
              { a with phase := .confirmed }) <
              pending (run.actions.set i { a with phase := .sent }) :=
            pending_set_confirmed_lt (run.actions.set i { a with phase := .sent }) i
              { a with phase := .sent } hi1 rfl
          have same := pending_set_sent run.actions i a hi live
          show pending ((run.actions.set i { a with phase := .sent }).set i
            { a with phase := .confirmed }) < n
          omega
        exact CanReach.after step1 (CanReach.after step2
          (CanReach.extend star3 (ih _ fewer w3 _ st3 rfl)))
      | sent =>
        obtain ⟨w1, step1, st1, gone⟩ := st.delete hi phase
        obtain ⟨w2, star2, st2⟩ := st1.confirm hi phase gone
        have fewer : pending (run.setPhase i a .confirmed).actions < n := by
          rw [← count]
          exact pending_set_confirmed_lt run.actions i a hi live
        exact CanReach.after step1 (CanReach.extend star2 (ih _ fewer w2 _ st2 rfl))
      | confirmed =>
        rw [phase] at live
        cases live
      | dead =>
        rw [phase] at live
        cases live

/-- **An orderly, staffed run can confirm every action, from every
reachable state.** When the run that holds the lock was never given up on,
has current targets, and lists manifests first (`Hub.Oci.Orderly`), and each
of its jobs that has not ended is claimed or can be claimed (`Staffed`),
some continuation of composite transactions records every delete request,
lets the provider act on each, records every confirmation, and finalizes
with the ledger. It ends with the lock free, the run `complete`, every
action `confirmed`, no object at any action's placement, and no leak
recorded.

This is the exit of a healthy run. The exit that needs no hypothesis is
`Reached.applying_run_can_complete`, which gives every open action up. Both
conditions here are necessary: a dead action is never confirmed
(`Hub.Oci.dead_never_confirmed`), a target rewritten after the plan cannot
be confirmed (`Hub.Oci.stale_target_unconfirmable`), a layer cannot be
dispatched before its manifest, and a job with no claim left can only
lapse. -/
theorem Reached.run_can_confirm (reached : Reached tm placements limit w)
    (orderly : Orderly r w.core.wire.reg run) (staffed : Staffed tm r w) :
    CanReach (Run tm)
      (fun w' => w'.core.wire.reg.lock = none ∧
        ∃ after, w'.core.wire.reg.runs r = some after ∧ after.phase = .complete ∧
          after.leaked = [] ∧
          ∀ a ∈ after.actions,
            a.phase = .confirmed ∧ w'.core.wire.reg.store a.placement a.digest = none) w :=
  Stage.confirms r _ w run ⟨reached, orderly, staffed⟩ rfl

end Hub.Oci.Registry
