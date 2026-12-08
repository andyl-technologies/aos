import Hub.Cache.Sched

/-!
# Deletion drains without an operator

Every unfinished deletion job reaches a terminal state by steps of workers
and the scheduler alone. An inventory may not begin while a deletion job is
unfinished, so this is what keeps collection from stopping for ever behind
one job nobody can run.

## What could hold a job open

A job is unfinished while it is blocked, pending, claimed, or waiting to be
retried. A claimed or retrying job always moves: its claim expires, it is
claimed again, and when its claims run out the scheduler records it dead
(`lapse`). A blocked job moves when its prerequisites are finished: it is
released if they all succeeded and recorded dead if one is dead
(`cascade`). Two things could still leave a job where no step applies:

* **A pending job whose claim is refused.** A claim is refused while some
  catalogued store path that needs the job's key still has its narinfo on
  the job's placement. The specified apply creates a job only when every
  such narinfo is confirmed gone or has an unfinished job, which it makes a
  prerequisite. `Covered` (`Hub.Cache.Sched`) is that fact carried forward: for an unfinished
  job, each such narinfo is recorded missing, or one of the job's
  prerequisites is clearing it and has not succeeded. A pending job's
  prerequisites all succeeded, so every such narinfo is missing and the
  claim is accepted.
* **A blocked job whose prerequisite never finishes.** A job's
  prerequisites are jobs created before it (`Sched.order`), so the first
  unfinished job in the table has only finished prerequisites. The run
  below always works on that job.

Neither needs references to be acyclic. A cycle of references is never
turned into a cycle of prerequisites, because a prerequisite is always a row
that already exists when the job is created; a member of a cycle whose
referrer has no job yet simply gets no job in that apply.

## The run

`effort` bounds the steps a job can still take: a blocked job is released
or cascaded, a pending job is claimed, and a claimed job is claimed again
until its claims run out. Each step of the run lowers the total
(`drain_step`), and the run changes only the job table, the receipts, and
the leak records. The run shown lets every claim expire; it is the worst
case, in which every worker crashes, and it ends with every job dead and a
leak record for each. The other case, in which the workers stay up and
every job that can succeed does, is `Hub.Cache.jobs_can_succeed`.

## Theorems

* `drain`: a measure that some step always lowers reaches zero.
* `AutoStep.step`, `auto_run`: a step without the operator is a step.
* `claim_accepted`: a started, unfinished job that has claims left is
  claimable at a late enough reading.
* `drain_step`: with a job unfinished, some step of a worker or the
  scheduler lowers the total effort.
* `deletion_can_drain`: **every deletion job reaches a terminal state with
  no operator step.**
* `find_row`, `sum_map_le`, `sum_map_lt`, `effort_touch`, `effort_lowered`,
  `effort_kept`, `first_unfinished`, `backlog_zero`: the lemmas the
  statements above are assembled from.
* `star_join`: a run of runs is a run.
-/

namespace Hub.Cache

variable [Placements]

open Hub.Job (Phase)

variable {w : World} {tm : Timing} {s : State}

omit [Placements] in
/-- **A measure that some step always lowers reaches zero.** If, wherever a
property holds and the measure is positive, some step keeps the property and
lowers the measure, then a run reaches a state with the property and measure
zero. -/
theorem drain {σ : Type} {step : σ → σ → Prop} (keep : σ → Prop) (measure : σ → Nat)
    (progress : ∀ s, keep s → 0 < measure s → ∃ t, step s t ∧ keep t ∧ measure t < measure s) :
    ∀ (n : Nat) (s : σ), measure s ≤ n → keep s → ∃ t, Star step s t ∧ keep t ∧ measure t = 0
  | 0, s, small, holds => ⟨s, .refl s, holds, Nat.le_zero.mp small⟩
  | n + 1, s, small, holds => by
    by_cases done : measure s = 0
    · exact ⟨s, .refl s, holds, done⟩
    · obtain ⟨t, st, kept, less⟩ := progress s holds (Nat.pos_of_ne_zero done)
      obtain ⟨u, run, keptU, zero⟩ := drain keep measure progress n t (by omega) kept
      exact ⟨u, Star.head st run, keptU, zero⟩

omit [Placements] in
/-- A run of runs is a run. -/
theorem star_join {σ : Type} {step : σ → σ → Prop} {s t : σ} (runs : Star (Star step) s t) :
    Star step s t := by
  induction runs with
  | refl => exact .refl _
  | tail _ last ih => exact ih.trans last

/-! ## Steps without an operator -/

/-- Whether a step is an operator's: abandoning a job, writing a location
off, or acknowledging the first sweep. -/
def Event.operator : Event → Bool
  | .job (.abandon _ _) => true
  | .writeOff _ => true
  | .acknowledge _ _ => true
  | _ => false

/-- One step of the specified protocol by anyone but an operator. -/
def AutoStep (w : World) (tm : Timing) (s t : State) : Prop :=
  ∃ e, e.operator = false ∧ allowed .strict w tm s e = true ∧ t = apply .strict w tm s e

/-- A step without the operator is a step. -/
theorem AutoStep.step {t : State} (auto : AutoStep w tm s t) : Step w tm s t :=
  let ⟨e, _, ok, eq⟩ := auto
  ⟨e, ok, eq⟩

/-- A run without the operator is a run. -/
theorem auto_run {t : State} (run : Star (AutoStep w tm) s t) : Star (Step w tm) s t := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact .tail ih step.step

/-! ## The run -/

/-- A bound on the steps a job can still take: a blocked job is released or
cascaded, a pending job is claimed, and a claimed or retrying job is claimed
until its claims run out and then recorded dead. -/
def effort (jtm : Hub.Job.Timing) (j : DelJob) : Nat :=
  match j.phase with
  | .blocked => jtm.maxClaims + 3
  | .pending => jtm.maxClaims + 2
  | .claimed _ _ => jtm.maxClaims - j.claims + 1
  | .retry _ => jtm.maxClaims - j.claims + 1
  | .succeeded _ => 0
  | .dead _ => 0

/-- The total effort of a job table. -/
def backlog (jtm : Hub.Job.Timing) (jobs : List DelJob) : Nat :=
  (jobs.map (effort jtm)).sum

/-- A table has no effort left exactly when no job is unfinished. -/
theorem backlog_zero {jtm : Hub.Job.Timing} {jobs : List DelJob} :
    backlog jtm jobs = 0 ↔ anyLive jobs = false := by
  induction jobs with
  | nil => simp [backlog, anyLive]
  | cons j rest ih =>
    simp only [backlog, List.map_cons, List.sum_cons, anyLive, List.any_cons,
      Bool.or_eq_false_iff] at ih ⊢
    have row : effort jtm j = 0 ↔ DelJob.live j = false := by
      cases hp : j.phase <;> simp [effort, hp, DelJob.live, Phase.terminal]
    rw [← ih, ← row]
    omega

omit [Placements] in
/-- Rewriting rows without raising a measure never raises its total. -/
theorem sum_map_le {α : Type} (μ : α → Nat) (g : α → α) (le : ∀ x, μ (g x) ≤ μ x) :
    ∀ l : List α, ((l.map g).map μ).sum ≤ (l.map μ).sum
  | [] => Nat.le_refl _
  | a :: rest => by
    have tail := sum_map_le μ g le rest
    have head := le a
    simp only [List.map_cons, List.sum_cons]
    omega

omit [Placements] in
/-- Rewriting rows without raising a measure, and lowering it on one row,
lowers its total. -/
theorem sum_map_lt {α : Type} (μ : α → Nat) (g : α → α) (le : ∀ x, μ (g x) ≤ μ x) :
    ∀ {l : List α} {x : α}, x ∈ l → μ (g x) < μ x → ((l.map g).map μ).sum < (l.map μ).sum
  | a :: rest, x, mem, lt => by
    have tail := sum_map_le μ g le rest
    have head := le a
    simp only [List.map_cons, List.sum_cons]
    rcases List.mem_cons.mp mem with rfl | later
    · omega
    · have ih := sum_map_lt μ g le later lt
      omega

/-- A row transition that never raises the effort does not raise it when
restricted to one identity. -/
theorem effort_touch {jtm : Hub.Job.Timing} {f : DelJob → DelJob}
    (le : ∀ x, effort jtm (f x) ≤ effort jtm x) (id : JobId) (x : DelJob) :
    effort jtm (Hub.Job.touch id f x) ≤ effort jtm x := by
  unfold Hub.Job.touch
  split
  · exact le x
  · exact Nat.le_refl _

/-- Releasing, cascading, claiming, and lapsing lower a row's effort when
they apply. -/
theorem effort_lowered (jtm : Hub.Job.Timing) (jobs : List DelJob) (x : DelJob) :
    (Hub.Job.releasable jobs x = true →
        effort jtm (Hub.Job.releaseRow jobs x) < effort jtm x) ∧
      (∀ now, Hub.Job.cascadable jobs x = true →
        effort jtm (Hub.Job.cascadeRow jobs now x) < effort jtm x) ∧
      (∀ worker now, Hub.Job.claimable jtm now x = true →
        effort jtm (Hub.Job.claimRow jtm worker now x) < effort jtm x) ∧
      (∀ now, Hub.Job.lapsedOut jtm now x = true →
        effort jtm (Hub.Job.lapseRow jtm now x) < effort jtm x) := by
  refine ⟨fun can => ?_, fun now can => ?_, fun worker now can => ?_, fun now can => ?_⟩
  · simp only [Hub.Job.releaseRow, can, ite_true]
    cases hp : x.phase <;> simp [Hub.Job.releasable, hp, Phase.isBlocked] at can
    simp [effort, hp]
  · simp only [Hub.Job.cascadeRow, can, ite_true]
    cases hp : x.phase <;> simp [Hub.Job.cascadable, hp, Phase.isBlocked] at can
    simp [effort, hp]
  · simp only [Hub.Job.claimRow, can, ite_true]
    simp only [Hub.Job.claimable, Bool.and_eq_true, decide_eq_true_eq] at can
    cases hp : x.phase <;> simp [hp] at can <;> simp only [effort, hp] <;> omega
  · simp only [Hub.Job.lapseRow, can, ite_true]
    cases hp : x.phase <;> simp [Hub.Job.lapsedOut, hp] at can
    simp only [effort, hp]
    omega

/-- None of the four raises a row's effort. -/
theorem effort_kept (jtm : Hub.Job.Timing) (jobs : List DelJob) (x : DelJob) :
    effort jtm (Hub.Job.releaseRow jobs x) ≤ effort jtm x ∧
      (∀ now, effort jtm (Hub.Job.cascadeRow jobs now x) ≤ effort jtm x) ∧
      (∀ worker now, effort jtm (Hub.Job.claimRow jtm worker now x) ≤ effort jtm x) ∧
      (∀ now, effort jtm (Hub.Job.lapseRow jtm now x) ≤ effort jtm x) := by
  have lowered := effort_lowered jtm jobs x
  refine ⟨?_, fun now => ?_, fun worker now => ?_, fun now => ?_⟩
  · cases can : Hub.Job.releasable jobs x
    · simp [Hub.Job.releaseRow, can]
    · exact Nat.le_of_lt (lowered.1 can)
  · cases can : Hub.Job.cascadable jobs x
    · simp [Hub.Job.cascadeRow, can]
    · exact Nat.le_of_lt (lowered.2.1 now can)
  · cases can : Hub.Job.claimable jtm now x
    · simp [Hub.Job.claimRow, can]
    · exact Nat.le_of_lt (lowered.2.2.1 worker now can)
  · cases can : Hub.Job.lapsedOut jtm now x
    · simp [Hub.Job.lapseRow, can]
    · exact Nat.le_of_lt (lowered.2.2.2 now can)

/-- With jobs ordered after their prerequisites, the first unfinished job
has only finished prerequisites. -/
theorem first_unfinished {jobs : List DelJob} (order : jobs.Pairwise fun a b => b.id ∉ a.needs)
    (own : ∀ j ∈ jobs, j.id ∉ j.needs) (some : anyLive jobs = true) :
    ∃ j ∈ jobs, j.phase.terminal = false ∧
      ∀ k ∈ jobs, k.id ∈ j.needs → k.phase.terminal = true := by
  cases found : jobs.find? DelJob.live with
  | none =>
    simp only [anyLive, List.any_eq_true] at some
    obtain ⟨x, hx, live⟩ := some
    have dead := List.find?_eq_none.mp found x hx
    exact absurd live dead
  | some j =>
    obtain ⟨live, as, bs, rfl, before⟩ := List.find?_eq_some_iff_append.mp found
    refine ⟨j, by simp, by simpa [DelJob.live] using live, fun k hk listed => ?_⟩
    rcases List.mem_append.mp hk with early | late
    · simpa [DelJob.live] using before k early
    · rcases List.mem_cons.mp late with rfl | after
      · exact absurd listed (own _ (by simp))
      · exact absurd listed
          ((List.pairwise_cons.mp (List.pairwise_append.mp order).2.1).1 k after)

/-- With distinct identities, looking a row's identity up finds that row. -/
theorem find_row {jobs : Jobs} (unique : jobs.jobs.Pairwise fun a b => a.id ≠ b.id) {j : DelJob}
    (hj : j ∈ jobs.jobs) : jobs.find j.id = some j := by
  cases found : jobs.find j.id with
  | none =>
    simp only [Hub.Job.State.find, List.find?_eq_none, decide_eq_true_eq] at found
    exact absurd rfl (found j hj)
  | some x =>
    obtain ⟨hx, same⟩ := findJob_some found
    rw [Hub.Job.unique_row unique hx hj same]

/-- **A started job with claims left is claimable.** Once a job's
prerequisites have succeeded, the cache's own conditions on a claim hold: no
inventory is building, because a job is unfinished, and every narinfo that
needs the job's key is recorded missing, because the prerequisites that
cleared them succeeded. -/
theorem claim_accepted (inv : Inv w s) (sched : Sched w tm s) {j : DelJob}
    (hj : j ∈ s.jobs.jobs) {now : Nat} (can : Hub.Job.claimable tm.job now j = true)
    (started : Hub.Job.released j = true) (worker : Nat) :
    allowed .strict w tm s (.job (.claim j.id worker now)) = true := by
  have live : j.phase.terminal = false := by
    cases hp : j.phase <;> simp [Hub.Job.claimable, hp, Phase.terminal] at can ⊢
  have found := find_row sched.table.ids_unique hj
  have idle : s.inventory.building.isNone = true := by
    cases building : s.inventory.building with
    | none => rfl
    | some b =>
      exact absurd (.inl ⟨j, hj, live, rfl⟩)
        (inv.scan_quiet (by simp [building]) j.id.loc.key)
  have gone : narinfoGone w s.objects s.presence j.id = true := by
    simp only [narinfoGone, List.all_eq_true, Bool.or_eq_true, Bool.not_eq_true',
      decide_eq_false_iff_not, decide_eq_true_eq]
    intro o ho
    by_cases need : j.id.loc.key ∈ needs w o.hash
    · rcases sched.covered j hj live o ho need with missing | ⟨k, hk, listed, _, unfinished⟩
      · exact .inr missing
      · obtain ⟨k', hk', same, done⟩ := sched.table.released_supplied j hj started k.id listed
        rw [Hub.Job.unique_row sched.table.ids_unique hk' hk same, unfinished] at done
        cases done
    · exact .inl need
  simp only [allowed, jobAllowed, found, can, idle, gone, Policy.strict, Bool.not_true,
    Bool.false_or, Bool.and_true, Bool.true_and, decide_eq_true_eq]
  exact ⟨j, hj, rfl, can⟩

/-- **With a job unfinished, a worker or the scheduler can lower the total
effort**, changing only the job table, the receipts, and the leak records.
The step works on the first unfinished job: it is released, or recorded dead
behind a dead prerequisite, or claimed, or, with its claims used up and its
last claim expired, recorded dead. -/
theorem drain_step (valid : tm.job.Valid) (inv : Inv w s) (sched : Sched w tm s)
    (some : anyLive s.jobs.jobs = true) :
    ∃ t, AutoStep w tm s t ∧ backlog tm.job t.jobs.jobs < backlog tm.job s.jobs.jobs ∧
      t.tickets = s.tickets ∧ t.inventory = s.inventory ∧ t.objects = s.objects ∧
      t.store = s.store ∧ t.presence = s.presence := by
  obtain ⟨j, hj, live, ready⟩ := first_unfinished sched.order sched.own some
  have wf := sched.table.wf j hj
  have found := find_row sched.table.ids_unique hj
  have lower : ∀ {f : DelJob → DelJob}, (∀ x, effort tm.job (f x) ≤ effort tm.job x) →
      effort tm.job (f j) < effort tm.job j →
      backlog tm.job (s.jobs.jobs.map (Hub.Job.touch j.id f)) < backlog tm.job s.jobs.jobs :=
    fun le lt => sum_map_lt (effort tm.job) _ (effort_touch le j.id) hj
      (by simpa [Hub.Job.touch] using lt)
  have claim : ∀ now, Hub.Job.claimable tm.job now j = true → Hub.Job.released j = true →
      ∃ t, AutoStep w tm s t ∧ backlog tm.job t.jobs.jobs < backlog tm.job s.jobs.jobs ∧
        t.tickets = s.tickets ∧ t.inventory = s.inventory ∧ t.objects = s.objects ∧
        t.store = s.store ∧ t.presence = s.presence := by
    intro now can started
    refine ⟨_, ⟨.job (.claim j.id 0 now), rfl, claim_accepted inv sched hj can started 0, rfl⟩,
      ?_, ?_, ?_, ?_, ?_, ?_⟩
    · simp only [apply, found]
      rw [jobApply_strict]
      exact lower (fun x => (effort_kept tm.job s.jobs.jobs x).2.2.1 0 now)
        ((effort_lowered tm.job s.jobs.jobs j).2.2.1 0 now can)
    all_goals simp only [apply, found]
  cases hp : j.phase with
  | succeeded result => simp [hp, Phase.terminal] at live
  | dead reason => simp [hp, Phase.terminal] at live
  | pending =>
    refine claim 0 ?_ (by simp [Hub.Job.released, hp])
    have attempts := valid.attempts_pos
    have cover := valid.claims_cover
    simp only [Hub.Job.Wf, hp] at wf
    simp only [Hub.Job.claimable, hp, Bool.and_true, decide_eq_true_eq]
    omega
  | retry after =>
    refine claim after ?_ (by simp [Hub.Job.released, hp])
    simp only [Hub.Job.Wf, hp] at wf
    simp only [Hub.Job.claimable, hp, Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨wf.2.2.2.1, Nat.le_refl _⟩
  | claimed owner expires =>
    by_cases left : j.claims < tm.job.maxClaims
    · refine claim expires ?_ (by simp [Hub.Job.released, hp])
      simp only [Hub.Job.claimable, hp, Bool.and_eq_true, decide_eq_true_eq]
      exact ⟨left, Nat.le_refl _⟩
    · have can : Hub.Job.lapsedOut tm.job expires j = true := by
        simp only [Hub.Job.lapsedOut, hp, Bool.and_eq_true, decide_eq_true_eq]
        omega
      refine ⟨_, ⟨.job (.lapse j.id expires), rfl, ?_, rfl⟩, ?_, rfl, rfl, rfl, rfl, rfl⟩
      · simp only [allowed, jobAllowed, decide_eq_true_eq]
        exact ⟨j, hj, rfl, can⟩
      · show backlog tm.job (jobApply .strict tm s.jobs (.lapse j.id expires)).jobs < _
        rw [jobApply_strict]
        exact lower (fun x => (effort_kept tm.job s.jobs.jobs x).2.2.2 expires)
          ((effort_lowered tm.job s.jobs.jobs j).2.2.2 expires can)
  | blocked =>
    cases sup : Hub.Job.supplied s.jobs.jobs j with
    | true =>
      have can : Hub.Job.releasable s.jobs.jobs j = true := by
        simp [Hub.Job.releasable, hp, Phase.isBlocked, sup]
      refine ⟨_, ⟨.job (.release j.id), rfl, ?_, rfl⟩, ?_, rfl, rfl, rfl, rfl, rfl⟩
      · simp only [allowed, jobAllowed, Policy.strict, ite_true, decide_eq_true_eq]
        exact ⟨j, hj, rfl, can⟩
      · show backlog tm.job (jobApply .strict tm s.jobs (.release j.id)).jobs < _
        rw [jobApply_strict]
        exact lower (fun x => (effort_kept tm.job s.jobs.jobs x).1)
          ((effort_lowered tm.job s.jobs.jobs j).1 can)
    | false =>
      have ⟨n, hn, unmet⟩ : ∃ n ∈ j.needs, ∀ k ∈ s.jobs.jobs, k.id = n →
          k.phase.isSucceeded = false := by
        simpa [Hub.Job.supplied] using sup
      obtain ⟨k, hk, rfl⟩ := sched.table.needs_exist j hj n hn
      have finished := ready k hk hn
      have unsupplied := unmet k hk rfl
      have isDead : k.phase.isDead = true := by
        cases hk' : k.phase <;>
          simp [hk', Phase.terminal, Phase.isSucceeded, Phase.isDead] at finished unsupplied ⊢
      have can : Hub.Job.cascadable s.jobs.jobs j = true := by
        simp only [Hub.Job.cascadable, hp, Phase.isBlocked, Bool.true_and, Hub.Job.doomed,
          List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq]
        exact ⟨k.id, hn, k, hk, rfl, isDead⟩
      refine ⟨_, ⟨.job (.cascade j.id 0), rfl, ?_, rfl⟩, ?_, rfl, rfl, rfl, rfl, rfl⟩
      · simp only [allowed, jobAllowed, decide_eq_true_eq]
        exact ⟨j, hj, rfl, can⟩
      · show backlog tm.job (jobApply .strict tm s.jobs (.cascade j.id 0)).jobs < _
        rw [jobApply_strict]
        exact lower (fun x => (effort_kept tm.job s.jobs.jobs x).2.1 0)
          ((effort_lowered tm.job s.jobs.jobs j).2.1 0 can)

/-- **Every deletion job reaches a terminal state with no operator step.**
From every reachable state, a run of workers and the scheduler alone reaches
a state with no unfinished job, having changed neither the tickets, the
inventory, the catalog, the store, nor the presence rows. No crashed worker,
exhausted retry, or dead prerequisite holds deletion, and with it the next
inventory, open for ever. -/
theorem deletion_can_drain (valid : tm.job.Valid) (reach : Reachable w tm s) :
    ∃ t, Star (AutoStep w tm) s t ∧ anyLive t.jobs.jobs = false ∧ t.tickets = s.tickets ∧
      t.inventory = s.inventory ∧ t.objects = s.objects ∧ t.store = s.store ∧
      t.presence = s.presence := by
  obtain ⟨t, run, ⟨_, tickets, inventory, objects, store, presence⟩, zero⟩ :=
    drain (step := AutoStep w tm)
      (fun t => Reachable w tm t ∧ t.tickets = s.tickets ∧ t.inventory = s.inventory ∧
        t.objects = s.objects ∧ t.store = s.store ∧ t.presence = s.presence)
      (fun t => backlog tm.job t.jobs.jobs)
      (fun t kept positive => by
        have some : anyLive t.jobs.jobs = true := by
          cases quiet : anyLive t.jobs.jobs
          · rw [backlog_zero.mpr quiet] at positive
            cases positive
          · rfl
        obtain ⟨u, auto, less, tickets, inventory, objects, store, presence⟩ :=
          drain_step valid (Inv.reach kept.1) (Sched.reach valid kept.1) some
        exact ⟨u, auto, ⟨.tail kept.1 auto.step, tickets.trans kept.2.1,
          inventory.trans kept.2.2.1, objects.trans kept.2.2.2.1, store.trans kept.2.2.2.2.1,
          presence.trans kept.2.2.2.2.2⟩, less⟩)
      _ s (Nat.le_refl _) ⟨reach, rfl, rfl, rfl, rfl, rfl⟩
  exact ⟨t, run, backlog_zero.mp zero, tickets, inventory, objects, store, presence⟩

end Hub.Cache
