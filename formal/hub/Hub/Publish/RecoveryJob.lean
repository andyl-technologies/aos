import Hub.Job
import Hub.Publish.Liveness
import Hub.Publish.Refine

/-!
# Recovery of a failed publication is a durable job

`Hub.Publish.Publication` says that recovery of a failed publication is done
by a background worker, and that the worker follows the durable job of
`Hub.Job`. This module proves it. It gives the job table that goes with a
registry's publication rows, shows that every step of the publication machine
is matched by steps of the job protocol, and reads the job protocol's
theorems back onto the publication rows.

## The mapping

There is one job per failed publication. The job's identity is the
publication id; it has no prerequisites, no payload, and a result that
carries no data.

```text
publication step                         job steps
---------------------------------------  ---------------------------
abort, expire (the publication fails)    submit
restoreDispatch, restoreFinish, release  none: the work of the job
retire                                   claim, then complete
every other step                         none
```

`JobRelated` says how to read the job table off the rows: every job row is
either untouched and `pending` for a publication that is `failed`, or
`succeeded` for a publication that is `retired`; and every `failed`
publication has its row. A publication retired as a former head has no job:
nothing had to be recovered.

## What the job protocol gives the rows

* The job table that goes with any reachable registry satisfies the job
  invariant (`recovery_job_invariant`).
* The retirement of a failed publication is recorded at most once, by the
  claim that completed it (`retirement_recorded_once`).
* The job's exit and the publication's exit are the same exit: a failed
  publication can be carried to `retired` by Hub-only steps, and the matching
  run of the job protocol ends with its job `succeeded`
  (`exits_correspond`). The job alone can also reach `succeeded`
  (`recovery_job_can_succeed`), which is the job protocol's own exit theorem.

## Where the rows differ from the pattern

A job's owner steps are fenced by the claim number: a worker that was taken
over is refused. The recovery steps of a publication carry no claim number.
They do not need one, because each is a compare-and-swap on the publication
rows whose guard is false once the step was taken: a second replica that
takes the same step is refused and changes nothing (`recovery_step_once`).
The claim therefore only spreads the work between replicas; it is not what
makes recovery safe. That is why the simulation maps the restore steps to no
job step: the job protocol never has to order them.

The job protocol can also abandon a job, record it dead when its claims run
out, and prune it. Recovery of a publication uses none of these: a failed
publication is never given up, because its pointers must be put back. The
simulation only ever takes `submit`, `claim`, and `complete`, so a recovery
job is never dead (`JobRelated.rows`).

## What is assumed

A valid `Hub.Job.Timing`. `Hub.Job.Timing.standard` is one
(`recovery_timing_valid`). No clock assumption: the clock readings the job
steps carry are arbitrary.

## Theorems

* `recovery_timing_valid`: the standard job constants are valid.
* `quiet_keeps_recovery`: a step that neither fails nor retires a publication
  leaves the set of failed publications and every retired publication as
  they were.
* `JobRelated.initial`: a registry with no publication is related to the empty
  job table.
* `failed_phase`: failing a publication changes that publication's state
  only.
* `JobRelated.fail`: submitting the job of a publication that has just failed
  keeps the relation.
* `claim_complete`, `claim_complete_other`: claiming and completing turns the
  untouched row into the finished row and leaves other jobs' rows alone.
* `autoRun_run`: a run of Hub-only steps is a run.
* `step_matched`: every publication step is matched by job steps that keep
  the relation and remove no job row.
* `recovery_simulates_job`: the relation is a simulation of the publication
  machine by the job protocol.
* `run_matched`: a run of the publication machine is matched by a run of the
  job protocol that keeps the relation and removes no job row.
* `recovery_job_invariant`: the job table of every reachable registry
  satisfies the job invariant.
* `retirement_recorded_once`: in that table every result is recorded at most
  once, and the job of a retired publication records exactly its last claim.
* `recovery_job_can_succeed`: the job of a failed publication can reach
  `succeeded` by worker steps alone.
* `exits_correspond`: a failed publication can be retired, and the matching
  job run ends with its job succeeded.
* `recovery_step_once`: each recovery step, taken a second time, is refused.
-/

namespace Hub.Publish.Publication

open Hub

variable {tm : Timing} {jt : Job.Timing}

/-- The job table of a registry's recovery work: jobs are named by
publication id, there is one anonymous worker, and neither the payload nor
the result carries data. -/
abbrev RecoveryJobs := Job.State Nat Unit Unit Unit

/-- One row of the recovery job table. -/
abbrev RecoveryJob := Job.Job Nat Unit Unit Unit

/-- The standard job constants are valid, so the simulation has an
instance. -/
theorem recovery_timing_valid : Job.Timing.standard.Valid :=
  Job.Timing.webhook_valid

/-- The job row of a publication that has just failed: ready to be claimed,
never claimed, with no prerequisites. -/
def waiting (id : Nat) : RecoveryJob :=
  { id := id, payload := (), needs := [], phase := .pending, attempt := 0, claims := 0,
    finished := none, recorded := [] }

/-- How the job table is read off the publication rows. -/
structure JobRelated (s : State) (j : RecoveryJobs) : Prop where
  /-- The publication rows satisfy their invariant. -/
  inv : Inv s
  /-- Every job row is the untouched row of a failed publication, or the
  succeeded row of a retired one. -/
  rows : ∀ r ∈ j.jobs,
    (r = waiting r.id ∧ s.phase r.id = some .failed) ∨
      (r.phase = .succeeded () ∧ s.phase r.id = some .retired)
  /-- Every failed publication has its job. -/
  covered : ∀ id, s.phase id = some .failed → ∃ r ∈ j.jobs, r.id = id

/-- A registry with no publication is related to the empty job table. -/
theorem JobRelated.initial (placements : List Nat) :
    JobRelated (State.initial placements) (Job.State.initial : RecoveryJobs) :=
  { inv := Inv.initial placements
    rows := fun _ h => nomatch h
    covered := fun _ h => by simp [State.initial] at h }

/-! ## Steps that do not touch recovery -/

/-- A step that neither fails nor retires a publication leaves recovery
alone: a failed publication stays failed, a retired one stays retired, and no
publication becomes failed. -/
theorem quiet_keeps_recovery {s : State} (inv : Inv s) {e : Event} (allowed : Allowed s e)
    (noAbort : ∀ id token, e ≠ .abort id token) (noExpire : ∀ id now, e ≠ .expire id now)
    (noRetire : ∀ id, e ≠ .retire id) (j : Nat) :
    (s.phase j = some .failed → (apply tm s e).phase j = some .failed) ∧
      (s.phase j = some .retired → (apply tm s e).phase j = some .retired) ∧
      ((apply tm s e).phase j = some .failed → s.phase j = some .failed) := by
  have headReady := inv.head_ready
  cases e <;> simp only [Allowed] at allowed <;> simp only [apply] <;>
    (try split) <;> grind [holds, setPhase]

/-- Failing a publication changes the state of that publication only, and it
was neither failed nor retired before. -/
theorem failed_phase (s : State) (id j : Nat) :
    (failed s id).phase j = if j = id then some .failed else s.phase j := by
  simp [failed, setPhase]

/-! ## The simulation -/

/-- Submitting the job of a publication that has just failed keeps the
relation. -/
theorem JobRelated.fail {s : State} {j : RecoveryJobs} (related : JobRelated s j) {id : Nat}
    (alive : s.phase id = some .preparing ∨ s.phase id = some .writingPointers)
    (next : Inv (failed s id)) :
    Job.Step jt j (Job.apply jt j (.submit id () [])) ∧
      JobRelated (failed s id) (Job.apply jt j (.submit id () [])) ∧
      ∀ r ∈ j.jobs, ∃ r' ∈ (Job.apply jt j (.submit id () [])).jobs, r'.id = r.id := by
  have unused : ∀ r ∈ j.jobs, r.id ≠ id := by
    intro r member same
    rcases related.rows r member with ⟨_, phase⟩ | ⟨_, phase⟩ <;> rw [same] at phase <;>
      rcases alive with h | h <;> rw [h] at phase <;> cases phase
  have submit : Job.Allowed jt j (.submit id () []) := ⟨unused, fun _ h => nomatch h⟩
  refine ⟨⟨_, submit, rfl⟩, ⟨next, ?_, ?_⟩, ?_⟩
  · intro r member
    simp only [Job.apply, List.mem_append, List.mem_singleton] at member
    rcases member with old | new
    · have other := unused r old
      simp only [failed_phase, other, ↓reduceIte]
      exact related.rows r old
    · subst new
      exact .inl ⟨rfl, by simp [failed_phase]⟩
  · intro k isFailed
    rw [failed_phase] at isFailed
    by_cases same : k = id
    · exact ⟨waiting id, by simp [Job.apply, waiting], same.symm⟩
    · simp only [same, ↓reduceIte] at isFailed
      obtain ⟨r, member, named⟩ := related.covered k isFailed
      exact ⟨r, by simp [Job.apply, member], named⟩
  · intro r member
    exact ⟨r, by simp [Job.apply, member], rfl⟩

/-- The job row of a publication once its retirement is recorded: claimed
once at reading zero and completed by that claim. -/
def done (id : Nat) : RecoveryJob :=
  { id := id, payload := (), needs := [], phase := .succeeded (), attempt := 0, claims := 1,
    finished := some 0, recorded := [1] }

/-- Claiming an untouched row and completing it under that claim yields the
finished row. -/
theorem claim_complete (valid : jt.Valid) (id : Nat) :
    Job.touch id (Job.completeRow 1 () 0) (Job.touch id (Job.claimRow jt () 0) (waiting id)) =
      done id := by
  have := valid.attempts_pos
  have := valid.claims_cover
  have room : 0 < jt.maxClaims := by omega
  simp [Job.touch, Job.claimRow, Job.claimable, Job.completeRow, Job.owned, waiting, done, room]

/-- A row of another job is left alone by the claim and the completion. -/
theorem claim_complete_other {id : Nat} {r : RecoveryJob} (other : r.id ≠ id) :
    Job.touch id (Job.completeRow 1 () 0) (Job.touch id (Job.claimRow jt () 0) r) = r := by
  simp [Job.touch, other]

/-- Every publication step is matched by job steps that keep the relation and
remove no job row. -/
theorem step_matched (valid : jt.Valid) {s t : State} {j : RecoveryJobs}
    (related : JobRelated s j) (step : Step tm s t) :
    ∃ k, Star (Job.Step jt) j k ∧ JobRelated t k ∧ ∀ r ∈ j.jobs, ∃ r' ∈ k.jobs, r'.id = r.id := by
  have next : Inv t := related.inv.step step
  obtain ⟨e, allowed, rfl⟩ := step
  have quiet : (∀ id token, e ≠ .abort id token) → (∀ id now, e ≠ .expire id now) →
      (∀ id, e ≠ .retire id) →
      ∃ k, Star (Job.Step jt) j k ∧ JobRelated (apply tm s e) k ∧
        ∀ r ∈ j.jobs, ∃ r' ∈ k.jobs, r'.id = r.id := by
    intro noAbort noExpire noRetire
    have kept := quiet_keeps_recovery (tm := tm) related.inv allowed noAbort noExpire noRetire
    refine ⟨j, .refl j, ⟨next, ?_, ?_⟩, fun r member => ⟨r, member, rfl⟩⟩
    · intro r member
      rcases related.rows r member with ⟨shape, phase⟩ | ⟨shape, phase⟩
      · exact .inl ⟨shape, (kept r.id).1 phase⟩
      · exact .inr ⟨shape, (kept r.id).2.1 phase⟩
    · intro id isFailed
      exact related.covered id ((kept id).2.2 isFailed)
  cases e with
  | abort id token =>
    have alive : s.phase id = some .preparing ∨ s.phase id = some .writingPointers := by
      simp only [Allowed, holds] at allowed
      rcases allowed with h | h
      · exact .inl h
      · exact .inr h.2.2
    obtain ⟨jobStep, rel, keeps⟩ := related.fail (jt := jt) alive next
    exact ⟨_, .single jobStep, rel, keeps⟩
  | expire id now =>
    have alive : s.phase id = some .preparing ∨ s.phase id = some .writingPointers := by
      simp only [Allowed, overdue] at allowed
      rcases allowed with h | h
      · exact .inl h.1
      · exact .inr h.1
    obtain ⟨jobStep, rel, keeps⟩ := related.fail (jt := jt) alive next
    exact ⟨_, .single jobStep, rel, keeps⟩
  | retire id =>
    simp only [Allowed] at allowed
    have isFailed := allowed.1
    obtain ⟨row, member, named⟩ := related.covered id isFailed
    have shape : row = waiting id := by
      rcases related.rows row member with ⟨shape, _⟩ | ⟨_, phase⟩
      · rw [named] at shape; exact shape
      · rw [named, isFailed] at phase; cases phase
    have := valid.attempts_pos
    have := valid.claims_cover
    have room : 0 < jt.maxClaims := by omega
    let claimed : RecoveryJobs := Job.apply jt j (.claim id () 0)
    let finished : RecoveryJobs := Job.apply jt claimed (.complete id 1 () 0)
    have claimAllowed : Job.Allowed jt j (.claim id () 0) :=
      ⟨row, member, named, by simp [shape, waiting, Job.claimable, room]⟩
    have claimStep : Job.Step jt j claimed := ⟨_, claimAllowed, rfl⟩
    have completeAllowed : Job.Allowed jt claimed (.complete id 1 () 0) := by
      refine ⟨Job.touch id (Job.claimRow jt () 0) row, ?_, ?_, ?_⟩
      · exact List.mem_map_of_mem member
      · simp [shape, waiting, Job.touch, Job.claimRow, Job.claimable, room]
      · simp [shape, waiting, Job.touch, Job.claimRow, Job.claimable, Job.owned, room]
    have completeStep : Job.Step jt claimed finished := ⟨_, completeAllowed, rfl⟩
    have rowsOf : ∀ r' ∈ finished.jobs, ∃ r ∈ j.jobs,
        r' = Job.touch id (Job.completeRow 1 () 0) (Job.touch id (Job.claimRow jt () 0) r) := by
      intro r' member'
      simp only [finished, claimed, Job.apply, Job.State.update, List.map_map,
        List.mem_map] at member'
      obtain ⟨r, old, rfl⟩ := member'
      exact ⟨r, old, rfl⟩
    have phaseOf : ∀ k, (apply tm s (.retire id)).phase k =
        if k = id then some .retired else s.phase k := by
      intro k; simp [apply, setPhase]
    refine ⟨finished, .tail (.single claimStep) completeStep, ⟨next, ?_, ?_⟩, ?_⟩
    · intro r' member'
      obtain ⟨r, old, rfl⟩ := rowsOf r' member'
      by_cases same : r.id = id
      · have isWaiting : r = waiting id := by
          rcases related.rows r old with ⟨shape', _⟩ | ⟨_, phase⟩
          · rw [same] at shape'; exact shape'
          · rw [same, isFailed] at phase; cases phase
        rw [isWaiting, claim_complete valid]
        exact .inr ⟨rfl, by simp [phaseOf, done]⟩
      · rw [claim_complete_other same, phaseOf]
        simp only [same, ↓reduceIte]
        exact related.rows r old
    · intro k isFailedK
      rw [phaseOf] at isFailedK
      by_cases same : k = id
      · simp [same] at isFailedK
      · simp only [same, ↓reduceIte] at isFailedK
        obtain ⟨r, old, namedK⟩ := related.covered k isFailedK
        have other : r.id ≠ id := namedK ▸ same
        refine ⟨r, ?_, namedK⟩
        have image : Job.touch id (Job.completeRow 1 () 0)
            (Job.touch id (Job.claimRow jt () 0) r) ∈ finished.jobs := by
          simp only [finished, claimed, Job.apply, Job.State.update, List.map_map]
          exact List.mem_map_of_mem (f := _ ∘ _) old
        rwa [claim_complete_other other] at image
    · intro r old
      refine ⟨Job.touch id (Job.completeRow 1 () 0) (Job.touch id (Job.claimRow jt () 0) r),
        ?_, ?_⟩
      · simp only [finished, claimed, Job.apply, Job.State.update, List.map_map]
        exact List.mem_map_of_mem (f := _ ∘ _) old
      · by_cases same : r.id = id
        · have isWaiting : r = waiting id := by
            rcases related.rows r old with ⟨shape', _⟩ | ⟨_, phase⟩
            · rw [same] at shape'; exact shape'
            · rw [same, isFailed] at phase; cases phase
          rw [isWaiting, claim_complete valid]; rfl
        · rw [claim_complete_other same]
  | create => exact quiet (by simp) (by simp) (by simp)
  | declare => exact quiet (by simp) (by simp) (by simp)
  | present => exact quiet (by simp) (by simp) (by simp)
  | openPointers => exact quiet (by simp) (by simp) (by simp)
  | renew => exact quiet (by simp) (by simp) (by simp)
  | beginAdvance => exact quiet (by simp) (by simp) (by simp)
  | dispatch => exact quiet (by simp) (by simp) (by simp)
  | land => exact quiet (by simp) (by simp) (by simp)
  | lose => exact quiet (by simp) (by simp) (by simp)
  | settle => exact quiet (by simp) (by simp) (by simp)
  | finalize => exact quiet (by simp) (by simp) (by simp)
  | commit => exact quiet (by simp) (by simp) (by simp)
  | restoreDispatch => exact quiet (by simp) (by simp) (by simp)
  | restoreFinish => exact quiet (by simp) (by simp) (by simp)
  | release => exact quiet (by simp) (by simp) (by simp)

/-- Recovery of failed publications is an instance of the durable job: the
relation is a simulation of the publication machine by the job protocol. -/
theorem recovery_simulates_job (valid : jt.Valid) :
    Simulates (Step tm) (Job.Step jt) JobRelated := by
  intro s t j related step
  obtain ⟨k, run, rel, _⟩ := step_matched valid related step
  exact ⟨k, run, rel⟩

/-- A run of the publication machine is matched by a run of the job protocol
that keeps the relation and removes no job row. -/
theorem run_matched (valid : jt.Valid) {s t : State} {j : RecoveryJobs}
    (run : Star (Step tm) s t) (related : JobRelated s j) :
    ∃ k, Star (Job.Step jt) j k ∧ JobRelated t k ∧ ∀ r ∈ j.jobs, ∃ r' ∈ k.jobs, r'.id = r.id := by
  induction run with
  | refl => exact ⟨j, .refl j, related, fun r member => ⟨r, member, rfl⟩⟩
  | tail _ step ih =>
    obtain ⟨k, runK, relK, keepsK⟩ := ih
    obtain ⟨m, runM, relM, keepsM⟩ := step_matched valid relK step
    refine ⟨m, runK.trans runM, relM, fun r member => ?_⟩
    obtain ⟨r', member', named'⟩ := keepsK r member
    obtain ⟨r'', member'', named''⟩ := keepsM r' member'
    exact ⟨r'', member'', named''.trans named'⟩

/-! ## What the job protocol says about the rows -/

/-- Every reachable registry has a job table, reached by steps of the job
protocol, that is related to it and satisfies the job invariant. -/
theorem recovery_job_invariant (valid : jt.Valid) {placements : List Nat} {s : State}
    (run : Star (Step tm) (State.initial placements) s) :
    ∃ j : RecoveryJobs, Star (Job.Step jt) Job.State.initial j ∧ JobRelated s j ∧ Job.Inv jt j :=
  (recovery_simulates_job valid).transport (fun _ _ inv step => Job.Inv.step valid inv step)
    run (JobRelated.initial placements) (Job.Inv.initial jt)

/-- In the job table of a reachable registry every result is recorded at most
once, and the job of a retired publication was recorded by its last claim:
the retirement of a failed publication is one logical commit, however many
replicas worked on it. -/
theorem retirement_recorded_once (valid : jt.Valid) {placements : List Nat} {s : State}
    (run : Star (Step tm) (State.initial placements) s) :
    ∃ j : RecoveryJobs, JobRelated s j ∧
      ∀ r ∈ j.jobs, r.recorded.length ≤ 1 ∧
        (s.phase r.id = some .retired → r.recorded = [r.claims]) := by
  obtain ⟨j, _, related, inv⟩ := recovery_job_invariant (jt := jt) valid run
  refine ⟨j, related, fun r member => ⟨Job.result_recorded_once inv member, fun retired => ?_⟩⟩
  rcases related.rows r member with ⟨_, phase⟩ | ⟨succeeded, _⟩
  · rw [retired] at phase; cases phase
  · exact Job.result_by_current_claim inv member succeeded

/-- The job of a failed publication can reach `succeeded` by worker steps
alone: this is the job protocol's exit, for the recovery job. -/
theorem recovery_job_can_succeed (valid : jt.Valid) {s : State} {j : RecoveryJobs}
    (related : JobRelated s j) (inv : Job.Inv jt j) {id : Nat}
    (isFailed : s.phase id = some .failed) :
    CanReach (Job.AutoStep jt)
      (fun k => ∃ r ∈ k.jobs, r.id = id ∧ r.phase = .succeeded ()) j := by
  obtain ⟨row, member, named⟩ := related.covered id isFailed
  have isPending : row.phase = .pending := by
    rcases related.rows row member with ⟨shape, _⟩ | ⟨_, phase⟩
    · rw [shape]; rfl
    · rw [named, isFailed] at phase; cases phase
  have exit := Job.pending_can_succeed valid inv member isPending () ()
  rwa [named] at exit

/-- A run of Hub-only steps is a run. -/
theorem autoRun_run {s t : State} (run : Star (AutoStep tm) s t) : Star (Step tm) s t := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact .tail ih step.step

/-- The two exits are one exit. A failed publication can be carried to
`retired` by Hub-only steps, and the run of the job protocol that matches
that run ends with the publication's job `succeeded`. -/
theorem exits_correspond (valid : jt.Valid) {s : State} {j : RecoveryJobs}
    (related : JobRelated s j) {id : Nat} (isFailed : s.phase id = some .failed) :
    ∃ t k, Star (AutoStep tm) s t ∧ Star (Job.Step jt) j k ∧ JobRelated t k ∧
      t.phase id = some .retired ∧ ∃ r ∈ k.jobs, r.id = id ∧ r.phase = .succeeded () := by
  obtain ⟨t, run, retired⟩ := failed_can_retire (tm := tm) s isFailed
  obtain ⟨k, jobRun, rel, keeps⟩ := run_matched (jt := jt) valid (autoRun_run run) related
  obtain ⟨row, member, named⟩ := related.covered id isFailed
  obtain ⟨row', member', named'⟩ := keeps row member
  refine ⟨t, k, run, jobRun, rel, retired, row', member', named'.trans named, ?_⟩
  rcases rel.rows row' member' with ⟨_, phase⟩ | ⟨succeeded, _⟩
  · rw [named', named, retired] at phase; cases phase
  · exact succeeded

/-! ## Where the rows differ from the pattern -/

/-- Each recovery step is a compare-and-swap whose guard is false once the
step was taken: a second replica that takes the same step is refused, at any
clock reading, with no claim number to compare. This is why recovery needs no
claim fence. -/
theorem recovery_step_once {s : State} (id p now later : Nat) :
    (Allowed s (.expire id now) → ¬ Allowed (apply tm s (.expire id now)) (.expire id later)) ∧
      (Allowed s (.restoreDispatch id p) →
        ¬ Allowed (apply tm s (.restoreDispatch id p)) (.restoreDispatch id p)) ∧
      (Allowed s (.restoreFinish id p) →
        ¬ Allowed (apply tm s (.restoreFinish id p)) (.restoreFinish id p)) ∧
      (Allowed s (.release id) → ¬ Allowed (apply tm s (.release id)) (.release id)) ∧
      (Allowed s (.retire id) → ¬ Allowed (apply tm s (.retire id)) (.retire id)) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;> intro _ <;>
    simp [Allowed, apply, overdue, failed, setPhase, setOp, setWm]

end Hub.Publish.Publication
