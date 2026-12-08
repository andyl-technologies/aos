import Hub.Job.Invariant

/-!
# The durable job: every job has an exit

No job row is ever stuck. From every state and for every job that is not
terminal there is a run that finishes it, and for a finished job there is a
run that removes it. The theorems here are statements of possibility
(`CanReach`): they promise no schedule, and need no assumption about clocks
or fairness. What they rule out is the state with no way forward, which is
the failure a long-lived service accumulates.

Two step relations are used. `Step` is every step, including the operator's
`abandon`. `AutoStep` leaves the operator out: a theorem over `AutoStep` says
the system's own workers, scheduler, and reapers can make the progress, with
nobody paged.

| A job that is | exits, without an operator, by |
| --- | --- |
| pending, or a due retry | claim, then complete or fail (`claimable_can_succeed`) |
| claimed, owner alive | complete or fail under its claim number |
| claimed, owner vanished, claims left | reclaim at the expiry, then complete (`claimed_can_exit`) |
| claimed, owner vanished, no claims left | lapse to dead (`claimed_can_exit`) |
| blocked, prerequisites succeeded | release, claim, complete (`blocked_can_succeed`) |
| blocked, a prerequisite dead | cascade to dead (`stalled_can_cascade`) |
| terminal, unreferenced | prune after retention (`terminal_can_be_pruned`) |

A blocked job whose prerequisites are still running waits for them, and they
have exits by the same table. An operator can end any job that is not
terminal at once (`can_abandon`).

## Theorems

* `AutoStep.step`: a step without the operator is a step.
* `crash_changes_nothing`: a worker crash changes no row; there is no release
  step, and a graceful shutdown is a crash.
* `can_abandon`: any job that is not terminal can be made dead by an
  operator.
* `claimable_can_succeed`: a claimable job can be claimed and completed.
* `pending_can_succeed`, `retry_can_succeed`: a pending job and a failed job
  can reach success.
* `claimed_can_exit`: a claimed job reaches a terminal phase without its
  owner and without an operator: there is no "running forever".
* `blocked_can_succeed`: a blocked job whose prerequisites succeeded can
  reach success.
* `stalled_can_cascade`: a job blocked behind a dead prerequisite can be made
  dead without an operator.
* `terminal_can_be_pruned`: a finished job nothing refers to can be removed.
-/

namespace Hub.Job

variable {ι ω ρ β : Type} [DecidableEq ι] {tm : Timing}

/-- Whether a step is the operator's. -/
def Event.operator : Event ι ω ρ β → Bool
  | .abandon _ _ => true
  | _ => false

/-- One step of the system with the operator left out. -/
def AutoStep (tm : Timing) (s t : State ι ω ρ β) : Prop :=
  ∃ e, e.operator = false ∧ Allowed tm s e ∧ t = apply tm s e

/-- A step without the operator is a step. -/
theorem AutoStep.step {s t : State ι ω ρ β} (auto : AutoStep tm s t) : Step tm s t :=
  let ⟨e, _, allowed, eq⟩ := auto
  ⟨e, allowed, eq⟩

/-- A worker crash changes no row. The worker's claim stays in the table
until it expires by some claimer's clock; nothing releases it. -/
theorem crash_changes_nothing (s : State ι ω ρ β) (worker : ω) :
    apply tm s (.crash worker) = s :=
  rfl

/-- A row is in the table after a transition is applied to its identity, in
its transformed form. -/
theorem mem_update_of {s : State ι ω ρ β} {j : Job ι ω ρ β} (hj : j ∈ s.jobs)
    (f : Job ι ω ρ β → Job ι ω ρ β) : f j ∈ (s.update j.id f).jobs := by
  have moved : touch j.id f j ∈ (s.update j.id f).jobs := List.mem_map_of_mem hj
  simpa [touch] using moved

/-- Any job that is not terminal can be made dead by an operator, in one
step, whatever state it is in. -/
theorem can_abandon {s : State ι ω ρ β} {j : Job ι ω ρ β} (hj : j ∈ s.jobs)
    (live : j.phase.terminal = false) :
    CanReach (Step tm)
      (fun t => ∃ j' ∈ t.jobs, j'.id = j.id ∧ j'.phase = .dead .abandoned) s := by
  refine CanReach.after ⟨.abandon j.id 0, ⟨j, hj, rfl, by simp [live]⟩, rfl⟩
    (CanReach.now ⟨abandonRow 0 j, mem_update_of hj _, ?_, ?_⟩)
  · simp [abandonRow, live]
  · simp [abandonRow, live]

/-- A claimable job can be claimed and completed: two steps, by any worker,
with any result. -/
theorem claimable_can_succeed {s : State ι ω ρ β} {j : Job ι ω ρ β} (hj : j ∈ s.jobs)
    {now : Nat} (can : claimable tm now j = true) (worker : ω) (result : ρ) :
    CanReach (AutoStep tm)
      (fun t => ∃ j' ∈ t.jobs, j'.id = j.id ∧ j'.phase = .succeeded result) s := by
  have id₁ : (claimRow tm worker now j).id = j.id := by simp [claimRow, can]
  have own₁ : owned (j.claims + 1) (claimRow tm worker now j) = true := by
    simp [claimRow, can, owned]
  have in₁ : claimRow tm worker now j ∈ (apply tm s (.claim j.id worker now)).jobs :=
    mem_update_of hj _
  have step₁ : AutoStep tm s (apply tm s (.claim j.id worker now)) :=
    ⟨.claim j.id worker now, rfl, ⟨j, hj, rfl, can⟩, rfl⟩
  have step₂ : AutoStep tm (apply tm s (.claim j.id worker now))
      (apply tm (apply tm s (.claim j.id worker now))
        (.complete j.id (j.claims + 1) result now)) :=
    ⟨.complete j.id (j.claims + 1) result now, rfl, ⟨_, in₁, id₁, own₁⟩, rfl⟩
  refine CanReach.after step₁ (CanReach.after step₂ (CanReach.now
    ⟨completeRow (j.claims + 1) result now (claimRow tm worker now j), ?_, ?_, ?_⟩))
  · exact id₁ ▸ mem_update_of in₁ (completeRow (j.claims + 1) result now)
  · simp [completeRow, own₁, id₁]
  · simp [completeRow, own₁]

/-- A pending job can reach success. -/
theorem pending_can_succeed (valid : tm.Valid) {s : State ι ω ρ β} (inv : Inv tm s)
    {j : Job ι ω ρ β} (hj : j ∈ s.jobs) (isPending : j.phase = .pending) (worker : ω)
    (result : ρ) :
    CanReach (AutoStep tm)
      (fun t => ∃ j' ∈ t.jobs, j'.id = j.id ∧ j'.phase = .succeeded result) s := by
  have wf := inv.wf j hj
  have := valid.attempts_pos
  have := valid.claims_cover
  have can : claimable tm 0 j = true := by
    simp only [Wf, isPending] at wf
    simp only [claimable, isPending, Bool.and_true, decide_eq_true_eq]
    omega
  exact claimable_can_succeed hj can worker result

/-- A job whose attempt failed can reach success: its retry comes due and it
has a claim left. -/
theorem retry_can_succeed {s : State ι ω ρ β} (inv : Inv tm s) {j : Job ι ω ρ β}
    (hj : j ∈ s.jobs) {after : Nat} (isRetry : j.phase = .retry after) (worker : ω)
    (result : ρ) :
    CanReach (AutoStep tm)
      (fun t => ∃ j' ∈ t.jobs, j'.id = j.id ∧ j'.phase = .succeeded result) s := by
  have wf := inv.wf j hj
  have can : claimable tm after j = true := by
    simp only [Wf, isRetry] at wf
    simp only [claimable, isRetry, Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨wf.2.2.2.1, Nat.le_refl _⟩
  exact claimable_can_succeed hj can worker result

/-- A claimed job reaches a terminal phase without its owner and without an
operator. If it has claims left, any worker whose clock reaches the expiry
reclaims it and completes it; if it has none, a reaper records it dead. No
job is "running forever" because the process that was running it is gone. -/
theorem claimed_can_exit {s : State ι ω ρ β} {j : Job ι ω ρ β} (hj : j ∈ s.jobs) {owner : ω}
    {expires : Nat} (isClaimed : j.phase = .claimed owner expires) (worker : ω) (result : ρ) :
    CanReach (AutoStep tm)
      (fun t => ∃ j' ∈ t.jobs, j'.id = j.id ∧ j'.phase.terminal = true) s := by
  by_cases left : j.claims < tm.maxClaims
  · have can : claimable tm expires j = true := by simp [claimable, isClaimed, left]
    obtain ⟨t, run, j', hj', same, done⟩ := claimable_can_succeed hj can worker result
    exact ⟨t, run, j', hj', same, by simp [done, Phase.terminal]⟩
  · have out : lapsedOut tm expires j = true := by
      simp only [lapsedOut, isClaimed, Bool.and_eq_true, decide_eq_true_eq]
      exact ⟨Nat.le_refl _, Nat.le_of_not_lt left⟩
    refine CanReach.after ⟨.lapse j.id expires, rfl, ⟨j, hj, rfl, out⟩, rfl⟩
      (CanReach.now ⟨lapseRow tm expires j, mem_update_of hj _, ?_, ?_⟩)
    · simp [lapseRow, out]
    · simp [lapseRow, out, Phase.terminal]

/-- A blocked job whose prerequisites have all succeeded can reach success. -/
theorem blocked_can_succeed (valid : tm.Valid) {s : State ι ω ρ β} (inv : Inv tm s)
    {j : Job ι ω ρ β} (hj : j ∈ s.jobs) (isBlocked : j.phase = .blocked)
    (ready : Supplied s.jobs j) (worker : ω) (result : ρ) :
    CanReach (AutoStep tm)
      (fun t => ∃ j' ∈ t.jobs, j'.id = j.id ∧ j'.phase = .succeeded result) s := by
  have wf := inv.wf j hj
  have := valid.attempts_pos
  have := valid.claims_cover
  have can : releasable s.jobs j = true := by
    simp [releasable, isBlocked, Phase.isBlocked, supplied_iff.mpr ready]
  have id₁ : (releaseRow s.jobs j).id = j.id := by simp [releaseRow, can]
  have in₁ : releaseRow s.jobs j ∈ (apply tm s (.release j.id)).jobs := mem_update_of hj _
  have claim₁ : claimable tm 0 (releaseRow s.jobs j) = true := by
    simp only [Wf, isBlocked] at wf
    simp only [releaseRow, can, ↓reduceIte, claimable, Bool.and_true, decide_eq_true_eq]
    omega
  have step₁ : AutoStep tm s (apply tm s (.release j.id)) :=
    ⟨.release j.id, rfl, ⟨j, hj, rfl, can⟩, rfl⟩
  obtain ⟨t, run, j', hj', same, done⟩ := claimable_can_succeed in₁ claim₁ worker result
  exact CanReach.after step₁ ⟨t, run, j', hj', same.trans id₁, done⟩

/-- A job blocked behind a dead prerequisite can be made dead without an
operator: the scheduler cascades it. Abandoning a job therefore never leaves
its dependents waiting forever for someone to notice. -/
theorem stalled_can_cascade {s : State ι ω ρ β} {j k : Job ι ω ρ β} (hj : j ∈ s.jobs)
    (isBlocked : j.phase = .blocked) (hk : k ∈ s.jobs) (listed : k.id ∈ j.needs)
    (dead : k.phase.isDead = true) :
    CanReach (AutoStep tm)
      (fun t => ∃ j' ∈ t.jobs, j'.id = j.id ∧ j'.phase = .dead .upstream) s := by
  have can : cascadable s.jobs j = true := by
    simp only [cascadable, isBlocked, Phase.isBlocked, Bool.true_and, doomed, List.any_eq_true,
      Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨k.id, listed, k, hk, rfl, dead⟩
  refine CanReach.after ⟨.cascade j.id 0, rfl, ⟨j, hj, rfl, can⟩, rfl⟩
    (CanReach.now ⟨cascadeRow s.jobs 0 j, mem_update_of hj _, ?_, ?_⟩)
  · simp [cascadeRow, can]
  · simp [cascadeRow, can]

/-- A finished job that no row lists as a prerequisite can be removed: once a
pruner's clock passes its retention, the row is deleted and no row with its
identity remains. Finished jobs do not accumulate. -/
theorem terminal_can_be_pruned {s : State ι ω ρ β} (inv : Inv tm s) {j : Job ι ω ρ β}
    (hj : j ∈ s.jobs) (done : j.phase.terminal = true)
    (unlisted : referenced s.jobs j.id = false) :
    CanReach (AutoStep tm) (fun t => ∀ j' ∈ t.jobs, j'.id ≠ j.id) s := by
  have wf := inv.wf j hj
  have stamped : ∃ at_, j.finished = some at_ := by
    cases hp : j.phase <;> simp_all [Wf, Phase.terminal, Option.isSome_iff_exists]
  obtain ⟨at_, hf⟩ := stamped
  have can : prunable tm (at_ + tm.retention) j = true := by simp [prunable, done, hf]
  refine CanReach.after
    ⟨.prune j.id (at_ + tm.retention), rfl, ⟨⟨j, hj, rfl, can⟩, unlisted⟩, rfl⟩
    (CanReach.now ?_)
  intro j' hj' same
  simp only [apply, List.mem_filter] at hj'
  have isJ : j' = j := unique_row inv.ids_unique hj'.1 hj same
  subst isJ
  simp [can] at hj'

end Hub.Job
