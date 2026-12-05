import Hub.Cache.Accounting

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
  prerequisite. `Covered` is that fact carried forward: for an unfinished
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
leak record for each. That a job whose worker stays up ends succeeded is
not proved here.

## Theorems

* `drain`: a measure that some step always lowers reaches zero.
* `AutoStep.step`, `auto_run`: a step without the operator is a step.
* `Sched.initial`, `Sched.step`, `Sched.reach`: the scheduling invariant
  holds in every reachable state.
* `claim_accepted`: a started, unfinished job that has claims left is
  claimable at a late enough reading.
* `drain_step`: with a job unfinished, some step of a worker or the
  scheduler lowers the total effort.
* `deletion_can_drain`: **every deletion job reaches a terminal state with
  no operator step.**
* `no_result`, `Covered.update`, `Covered.rows`, `Sched.still`,
  `Sched.update`, `Table.add`, `Table.rows`, `Table.grow`, `find_row`,
  `sum_map_le`, `sum_map_lt`, `effort_touch`, `effort_lowered`,
  `effort_kept`, `first_unfinished`, `backlog_zero`: the lemmas the
  statements above are assembled from.
-/

namespace Hub.Cache

open Hub.Job (Phase)

variable {w : World} {tm : Timing} {s : State}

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

/-! ## The scheduling invariant -/

/-- For every unfinished job and every catalogued store path that needs the
job's key, the store path's narinfo on the job's placement is recorded
missing, or one of the job's prerequisites clears it and has not
succeeded. -/
def Covered (w : World) (objects : List Obj) (presence : Loc → Pres) (jobs : List DelJob) :
    Prop :=
  ∀ j ∈ jobs, j.phase.terminal = false → ∀ o ∈ objects, j.id.loc.key ∈ needs w o.hash →
    presence ⟨j.id.loc.placement, .narinfo o.hash⟩ = .missing ∨
      ∃ k ∈ jobs, k.id ∈ j.needs ∧ k.id.loc = ⟨j.id.loc.placement, .narinfo o.hash⟩ ∧
        k.phase.isSucceeded = false

/-- What makes the job table schedulable. -/
structure Sched (w : World) (tm : Timing) (s : State) : Prop where
  /-- The table satisfies the job protocol's invariant. -/
  table : Hub.Job.Inv tm.job s.jobs
  /-- A job's prerequisites are rows before it. -/
  order : s.jobs.jobs.Pairwise fun a b => b.id ∉ a.needs
  /-- No job is its own prerequisite. -/
  own : ∀ j ∈ s.jobs.jobs, j.id ∉ j.needs
  /-- An unfinished job's claim-time condition is met or being worked on. -/
  covered : Covered w s.objects s.presence s.jobs.jobs

/-- The empty cache is schedulable. -/
theorem Sched.initial (w : World) (tm : Timing) : Sched w tm State.initial :=
  { table := Hub.Job.Inv.initial tm.job
    order := .nil
    own := fun _ h => nomatch h
    covered := fun _ h => nomatch h }

/-- The condition survives a change of catalog that adds no store path and
a change of presence that keeps every `missing` row. -/
theorem Covered.rows {objects objects' : List Obj} {presence presence' : Loc → Pres}
    {jobs : List DelJob} (covered : Covered w objects presence jobs)
    (hashes : ∀ o' ∈ objects', ∃ o ∈ objects, o.hash = o'.hash)
    (keep : ∀ l, presence l = .missing → presence' l = .missing) :
    Covered w objects' presence' jobs := by
  intro j hj live o' ho' need
  obtain ⟨o, ho, same⟩ := hashes o' ho'
  rw [← same] at need ⊢
  exact (covered j hj live o ho need).imp_left (keep _)

/-- A step that leaves the job table, the presence rows, and the catalog's
store paths alone keeps the cache schedulable. -/
theorem Sched.still (sched : Sched w tm s) {s' : State} (jobs : s'.jobs = s.jobs)
    (presence : s'.presence = s.presence)
    (hashes : ∀ o' ∈ s'.objects, ∃ o ∈ s.objects, o.hash = o'.hash) : Sched w tm s' :=
  { table := jobs ▸ sched.table
    order := jobs ▸ sched.order
    own := jobs ▸ sched.own
    covered := by
      rw [jobs]
      exact sched.covered.rows hashes fun l h => by rw [presence]; exact h }

/-- No row transition but a completion records a result. -/
theorem no_result (tm : Hub.Job.Timing) (jobs : List DelJob) (x : DelJob) :
    (∀ worker now, (Hub.Job.claimRow tm worker now x).phase.isSucceeded = true →
        x.phase.isSucceeded = true) ∧
      (∀ claim now, (Hub.Job.beatRow tm claim now x).phase.isSucceeded = true →
        x.phase.isSucceeded = true) ∧
      (∀ claim now, (Hub.Job.failRow tm claim now x).phase.isSucceeded = true →
        x.phase.isSucceeded = true) ∧
      (∀ now, (Hub.Job.lapseRow tm now x).phase.isSucceeded = true →
        x.phase.isSucceeded = true) ∧
      (∀ now, (Hub.Job.abandonRow now x).phase.isSucceeded = true →
        x.phase.isSucceeded = true) ∧
      ((Hub.Job.releaseRow jobs x).phase.isSucceeded = true → x.phase.isSucceeded = true) ∧
      (∀ now, (Hub.Job.cascadeRow jobs now x).phase.isSucceeded = true →
        x.phase.isSucceeded = true) := by
  refine ⟨fun worker now => ?_, fun claim now => ?_, fun claim now => ?_, fun now => ?_,
    fun now => ?_, ?_, fun now => ?_⟩
  · unfold Hub.Job.claimRow
    split
    · intro h; simp [Phase.isSucceeded] at h
    · exact id
  · unfold Hub.Job.beatRow
    split
    · split
      · intro h; simp [Phase.isSucceeded] at h
      · exact id
    · exact id
  · unfold Hub.Job.failRow
    split
    · split
      · intro h; simp [Phase.isSucceeded] at h
      · intro h; simp [Phase.isSucceeded] at h
    · exact id
  · unfold Hub.Job.lapseRow
    split
    · intro h; simp [Phase.isSucceeded] at h
    · exact id
  · unfold Hub.Job.abandonRow
    split
    · exact id
    · intro h; simp [Phase.isSucceeded] at h
  · unfold Hub.Job.releaseRow
    split
    · intro h; simp [Phase.isSucceeded] at h
    · exact id
  · unfold Hub.Job.cascadeRow
    split
    · intro h; simp [Phase.isSucceeded] at h
    · exact id

/-- The condition survives a lawful row transition, provided a row that
gains a result has its location recorded missing by the same step. -/
theorem Covered.update {objects : List Obj} {presence presence' : Loc → Pres}
    {jobs : List DelJob} (covered : Covered w objects presence jobs) {f : DelJob → DelJob}
    (lawful : Hub.Job.Lawful tm.job jobs f) (id : JobId)
    (keep : ∀ l, presence l = .missing → presence' l = .missing)
    (done : ∀ x ∈ jobs, x.id = id → (f x).phase.isSucceeded = true →
      x.phase.isSucceeded = true ∨ presence' x.id.loc = .missing) :
    Covered w objects presence' (jobs.map (Hub.Job.touch id f)) := by
  have law := Hub.Job.touch_lawful lawful id
  intro j' hj' live o ho need
  obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hj'
  have wasLive : j.phase.terminal = false := by
    cases terminal : j.phase.terminal
    · rfl
    · rw [law.settled j terminal, terminal] at live
      cases live
  rw [law.id] at need ⊢
  rcases covered j hj wasLive o ho need with gone | ⟨k, hk, listed, at_, unfinished⟩
  · exact .inl (keep _ gone)
  · cases result : (Hub.Job.touch id f k).phase.isSucceeded
    · exact .inr ⟨_, List.mem_map_of_mem hk, by rw [law.id, law.needs]; exact listed,
        by rw [law.id]; exact at_, result⟩
    · by_cases named : k.id = id
      · have moved : (f k).phase.isSucceeded = true := by
          simpa [Hub.Job.touch, named] using result
        rcases done k hk named moved with was | cleared
        · rw [was] at unfinished
          cases unfinished
        · rw [at_] at cleared
          exact .inl cleared
      · have same : Hub.Job.touch id f k = k := by simp [Hub.Job.touch, named]
        rw [same, unfinished] at result
        cases result

/-- A lawful row transition keeps the cache schedulable, under the same
proviso. -/
theorem Sched.update (sched : Sched w tm s) {id : JobId} {f : DelJob → DelJob}
    (lawful : Hub.Job.Lawful tm.job s.jobs.jobs f) {s' : State}
    (jobs : s'.jobs = s.jobs.update id f) (objects : s'.objects = s.objects)
    (keep : ∀ l, s.presence l = .missing → s'.presence l = .missing)
    (done : ∀ x ∈ s.jobs.jobs, x.id = id → (f x).phase.isSucceeded = true →
      x.phase.isSucceeded = true ∨ s'.presence x.id.loc = .missing) : Sched w tm s' := by
  have law := Hub.Job.touch_lawful lawful id
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [jobs]
    exact sched.table.update id lawful
  · rw [jobs]
    refine List.pairwise_map.mpr (sched.order.imp ?_)
    intro a b apart
    rw [law.id, law.needs]
    exact apart
  · rw [jobs]
    intro j' hj'
    obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hj'
    rw [law.id, law.needs]
    exact sched.own j hj
  · rw [jobs, objects]
    exact sched.covered.update lawful id keep done

/-! ## The jobs an apply creates -/

/-- What the job table satisfies while an apply adds to it. The presence
rows are the ones the apply read. -/
structure Table (tm : Hub.Job.Timing) (w : World) (objects : List Obj) (presence : Loc → Pres)
    (epoch : Nat) (jobs : List DelJob) : Prop where
  /-- The table satisfies the job protocol's invariant. -/
  table : Hub.Job.Inv tm ⟨jobs⟩
  /-- A job's prerequisites are rows before it. -/
  order : jobs.Pairwise fun a b => b.id ∉ a.needs
  /-- No job is its own prerequisite. -/
  own : ∀ j ∈ jobs, j.id ∉ j.needs
  /-- An unfinished job's claim-time condition is met or being worked on. -/
  covered : Covered w objects presence jobs
  /-- Every job of the apply's own epoch is unfinished. -/
  fresh : ∀ j ∈ jobs, j.id.epoch = epoch → j.phase.terminal = false

/-- Adding one new job keeps the table's properties, if no unfinished job
targets its location, its prerequisites are rows, and its claim-time
condition is met or covered by them. -/
theorem Table.add {jtm : Hub.Job.Timing} {objects : List Obj} {presence : Loc → Pres}
    {epoch : Nat} {jobs : List DelJob} (t : Table jtm w objects presence epoch jobs) {p : Placement}
    {k : Key} {i : Identity} {wanted : List JobId}
    (free : ∀ x ∈ jobs, x.phase.terminal = false → x.id.loc ≠ ⟨p, k⟩)
    (exist : ∀ n ∈ wanted, ∃ x ∈ jobs, x.id = n)
    (cover : ∀ o ∈ objects, k ∈ needs w o.hash →
      presence ⟨p, .narinfo o.hash⟩ = .missing ∨
        ∃ x ∈ jobs, x.id ∈ wanted ∧ x.id.loc = ⟨p, .narinfo o.hash⟩ ∧
          x.phase.isSucceeded = false) :
    Table jtm w objects presence epoch (jobs ++ [newJob ⟨⟨p, k⟩, epoch⟩ i wanted]) := by
  have apart : ∀ x ∈ jobs, x.id ≠ (⟨⟨p, k⟩, epoch⟩ : JobId) := by
    intro x hx same
    exact free x hx (t.fresh x hx (by rw [same])) (by rw [same])
  have unlisted : (⟨⟨p, k⟩, epoch⟩ : JobId) ∉ wanted := by
    intro listed
    obtain ⟨x, hx, same⟩ := exist _ listed
    exact apart x hx same
  refine ⟨⟨?_, ?_, ?_, ?_⟩, ?_, ?_, ?_, ?_⟩
  · refine List.pairwise_append.mpr ⟨t.table.ids_unique, List.pairwise_singleton _ _, ?_⟩
    intro a ha b hb
    rw [List.mem_singleton.mp hb]
    exact apart a ha
  · intro j hj n hn
    rcases List.mem_append.mp hj with old | new
    · obtain ⟨x, hx, same⟩ := t.table.needs_exist j old n hn
      exact ⟨x, List.mem_append_left _ hx, same⟩
    · rw [List.mem_singleton.mp new] at hn
      obtain ⟨x, hx, same⟩ := exist n hn
      exact ⟨x, List.mem_append_left _ hx, same⟩
  · intro j hj
    rcases List.mem_append.mp hj with old | new
    · exact t.table.wf j old
    · rw [List.mem_singleton.mp new]
      unfold Hub.Job.Wf newJob
      split <;> simp
  · intro j hj started
    rcases List.mem_append.mp hj with old | new
    · exact (t.table.released_supplied j old started).mono fun x hx _ =>
        List.mem_append_left _ hx
    · rw [List.mem_singleton.mp new] at started ⊢
      intro n hn
      have none : wanted = [] := by
        cases wanted with
        | nil => rfl
        | cons a rest => simp [Hub.Job.released, newJob] at started
      rw [show (newJob ⟨⟨p, k⟩, epoch⟩ i wanted).needs = wanted from rfl, none] at hn
      cases hn
  · refine List.pairwise_append.mpr ⟨t.order, List.pairwise_singleton _ _, ?_⟩
    intro a ha b hb listed
    rw [List.mem_singleton.mp hb] at listed
    obtain ⟨x, hx, same⟩ := t.table.needs_exist a ha _ listed
    exact apart x hx same
  · intro j hj
    rcases List.mem_append.mp hj with old | new
    · exact t.own j old
    · rw [List.mem_singleton.mp new]
      exact unlisted
  · intro j hj live o ho need
    rcases List.mem_append.mp hj with old | new
    · exact (t.covered j old live o ho need).imp_right fun ⟨x, hx, rest⟩ =>
        ⟨x, List.mem_append_left _ hx, rest⟩
    · rw [List.mem_singleton.mp new] at need ⊢
      exact (cover o ho need).imp_right fun ⟨x, hx, rest⟩ => ⟨x, List.mem_append_left _ hx, rest⟩
  · intro j hj _
    rcases List.mem_append.mp hj with old | new
    · exact t.fresh j old ‹_›
    · rw [List.mem_singleton.mp new]
      exact newJob_live _ _ _

/-- The jobs an apply creates for one key keep the table's properties. -/
theorem Table.rows {jtm : Hub.Job.Timing} {objects : List Obj} {presence : Loc → Pres}
    {epoch : Nat} {acc : List DelJob} (t : Table jtm w objects presence epoch acc)
    (held : Key → Bool) (k : Key) :
    Table jtm w objects presence epoch
      (acc ++ keyRows w objects presence epoch true held acc k) := by
  have fact : ∀ p j, keyRow w objects presence epoch true held acc k p = some j →
      (∀ x ∈ acc, x.phase.terminal = false → x.id.loc ≠ ⟨p, k⟩) ∧ j.id.loc = ⟨p, k⟩ ∧
        ∀ jobs, Table jtm w objects presence epoch jobs → (∀ x ∈ acc, x ∈ jobs) →
          (∀ x ∈ jobs, x.phase.terminal = false → x.id.loc ≠ ⟨p, k⟩) →
          Table jtm w objects presence epoch (jobs ++ [j]) := by
    intro p j made
    obtain ⟨i, rfl, _, _, free, clear⟩ := keyRow_some made
    refine ⟨free, rfl, fun jobs tj sub freeJobs => ?_⟩
    refine tj.add freeJobs (fun n hn => ?_) (fun o ho need => ?_)
    · simp only [keyNeeds, List.mem_map, List.mem_filter] at hn
      obtain ⟨x, ⟨hx, _⟩, same⟩ := hn
      exact ⟨x, sub x hx, same⟩
    · simp only [keyClear, List.all_eq_true, Bool.or_eq_true, Bool.not_eq_true',
        decide_eq_false_iff_not, Bool.and_eq_true] at clear
      rcases clear o ho with no | ⟨_, settling⟩
      · exact absurd need no
      · simp only [narinfoSettling, Bool.or_eq_true, decide_eq_true_eq, List.any_eq_true,
          Bool.and_eq_true] at settling
        rcases settling with gone | ⟨x, hx, live, at_⟩
        · exact .inl gone
        · refine .inr ⟨x, sub x hx, ?_, at_, ?_⟩
          · simp only [keyNeeds, List.mem_map, List.mem_filter]
            exact ⟨x, ⟨hx, by simp [live, at_, need]⟩, rfl⟩
          · cases hp : x.phase <;> simp_all [DelJob.live, Phase.terminal, Phase.isSucceeded]
  have shape : keyRows w objects presence epoch true held acc k =
      (keyRow w objects presence epoch true held acc k .primary).toList ++
        (keyRow w objects presence epoch true held acc k .replica).toList := by
    unfold keyRows Placement.all
    cases a : keyRow w objects presence epoch true held acc k .primary <;>
      cases b : keyRow w objects presence epoch true held acc k .replica <;>
      simp [a, b]
  rw [shape]
  cases first : keyRow w objects presence epoch true held acc k .primary with
  | none =>
    cases second : keyRow w objects presence epoch true held acc k .replica with
    | none => simpa using t
    | some b =>
      obtain ⟨free, _, add⟩ := fact _ b second
      simpa using add acc t (fun _ h => h) free
  | some a =>
    obtain ⟨freeA, atA, addA⟩ := fact _ a first
    have one := addA acc t (fun _ h => h) freeA
    cases second : keyRow w objects presence epoch true held acc k .replica with
    | none => simpa using one
    | some b =>
      obtain ⟨freeB, _, addB⟩ := fact _ b second
      have two := addB (acc ++ [a]) one (fun x hx => List.mem_append_left _ hx) (by
        intro x hx live
        rcases List.mem_append.mp hx with old | new
        · exact freeB x old live
        · rw [List.mem_singleton.mp new, atA]
          intro same
          cases same)
      simpa using two

/-- The jobs an apply creates keep the table's properties. -/
theorem Table.grow {jtm : Hub.Job.Timing} {objects : List Obj} {presence : Loc → Pres}
    {epoch : Nat} (held : Key → Bool) :
    ∀ (keys : List Key) {acc : List DelJob}, Table jtm w objects presence epoch acc →
      Table jtm w objects presence epoch
        (acc ++ keyJobs w objects presence epoch true held acc keys)
  | [], acc, t => by simpa [keyJobs] using t
  | k :: rest, acc, t => by
    have grown := Table.grow held rest (t.rows held k)
    simpa [keyJobs, List.append_assoc] using grown

/-! ## Every step -/

/-- **Every step keeps the cache schedulable.** A step of a worker or the
scheduler is a lawful row transition, and only a completion records a
result, in the step that records the location missing. An apply adds jobs
whose prerequisites are rows already in the table. A publication happens
only with no job unfinished. -/
theorem Sched.step (valid : tm.job.Valid) {t : State} (inv : Inv w s) (sched : Sched w tm s)
    (step : Step w tm s t) : Sched w tm t := by
  obtain ⟨e, ok, rfl⟩ := step
  have same : ∀ o' ∈ s.objects, ∃ o ∈ s.objects, o.hash = o'.hash := fun o h => ⟨o, h, rfl⟩
  cases e with
  | job e =>
    have jstep := job_step ok
    cases e with
    | submit id payload needs => simp [allowed, jobAllowed] at ok
    | release id =>
      exact sched.update (id := id) (Hub.Job.releaseRow_lawful s.jobs.jobs) (jobApply_strict tm s.jobs (.release id)) rfl
        (fun _ h => h) fun x _ _ h => .inl ((no_result tm.job s.jobs.jobs x).2.2.2.2.2.1 h)
    | claim id worker now =>
      simp only [apply]
      split
      · exact sched.update (id := id) (Hub.Job.claimRow_lawful valid s.jobs.jobs worker now)
          (jobApply_strict tm s.jobs (.claim id worker now)) rfl (fun _ h => h)
          fun x _ _ h => .inl ((no_result tm.job s.jobs.jobs x).1 worker now h)
      · exact sched
    | heartbeat id claim now =>
      exact sched.update (id := id) (Hub.Job.beatRow_lawful s.jobs.jobs claim now)
        (jobApply_strict tm s.jobs (.heartbeat id claim now)) rfl (fun _ h => h)
        fun x _ _ h => .inl ((no_result tm.job s.jobs.jobs x).2.1 claim now h)
    | complete id claim result now =>
      refine sched.update (id := id) (Hub.Job.completeRow_lawful s.jobs.jobs claim result now)
        (jobApply_strict tm s.jobs (.complete id claim result now)) rfl (fun l gone => ?_) (fun x _ named _ => .inr ?_)
      · show (if l = id.loc then Pres.missing else s.presence l) = _
        split
        · rfl
        · exact gone
      · show (if x.id.loc = id.loc then Pres.missing else s.presence x.id.loc) = _
        rw [named]
        simp
    | fail id claim now =>
      exact sched.update (id := id) (Hub.Job.failRow_lawful s.jobs.jobs claim now)
        (jobApply_strict tm s.jobs (.fail id claim now)) rfl (fun _ h => h)
        fun x _ _ h => .inl ((no_result tm.job s.jobs.jobs x).2.2.1 claim now h)
    | lapse id now =>
      exact sched.update (id := id) (Hub.Job.lapseRow_lawful s.jobs.jobs now)
        (jobApply_strict tm s.jobs (.lapse id now)) rfl (fun _ h => h)
        fun x _ _ h => .inl ((no_result tm.job s.jobs.jobs x).2.2.2.1 now h)
    | cascade id now =>
      exact sched.update (id := id) (Hub.Job.cascadeRow_lawful s.jobs.jobs now)
        (jobApply_strict tm s.jobs (.cascade id now)) rfl (fun _ h => h)
        fun x _ _ h => .inl ((no_result tm.job s.jobs.jobs x).2.2.2.2.2.2 now h)
    | abandon id now =>
      exact sched.update (id := id) (Hub.Job.abandonRow_lawful s.jobs.jobs now)
        (jobApply_strict tm s.jobs (.abandon id now)) rfl (fun _ h => h)
        fun x _ _ h => .inl ((no_result tm.job s.jobs.jobs x).2.2.2.2.1 now h)
    | prune id now =>
      have table := sched.table.step valid jstep
      simp only [allowed, jobAllowed, Bool.and_eq_true, decide_eq_true_eq] at ok
      have unlisted := Hub.Job.referenced_false ok.1.2
      have kept : ∀ j ∈ (jobApply .strict tm s.jobs (.prune id now)).jobs, j ∈ s.jobs.jobs := by
        intro j hj
        rw [jobApply_strict] at hj
        exact (List.mem_filter.mp hj).1
      refine ⟨table, ?_, fun j hj => sched.own j (kept j hj), ?_⟩
      · show List.Pairwise _ (jobApply .strict tm s.jobs (.prune id now)).jobs
        rw [jobApply_strict]
        exact sched.order.filter _
      · intro j hj live o ho need
        refine (sched.covered j (kept j hj) live o ho need).imp_right ?_
        rintro ⟨k, hk, listed, rest⟩
        refine ⟨k, ?_, listed, rest⟩
        show k ∈ (jobApply .strict tm s.jobs (.prune id now)).jobs
        rw [jobApply_strict]
        refine List.mem_filter.mpr ⟨hk, ?_⟩
        have other : k.id ≠ id := fun named => unlisted j (kept j hj) (named ▸ listed)
        simp [other]
    | crash worker => exact sched.still (jobApply_strict tm s.jobs (.crash worker)) rfl same
  | gcApply plan now =>
    cases found : findPlan s.plans plan with
    | none =>
      simp only [apply, found]
      exact sched
    | some p =>
      simp only [apply, found]
      have hashes : ∀ o' ∈ s.objects.map (tombstone (applied .strict w s p) now),
          ∃ o ∈ s.objects, o.hash = o'.hash := by
        intro o' ho'
        obtain ⟨o, ho, rfl⟩ := List.mem_map.mp ho'
        exact ⟨o, ho, by simp⟩
      have start : Table tm.job w (s.objects.map (tombstone (applied .strict w s p) now))
          s.presence s.epoch s.jobs.jobs :=
        { table := sched.table
          order := sched.order
          own := sched.own
          covered := sched.covered.rows hashes fun _ h => h
          fresh := fun j hj now => absurd now (Nat.ne_of_lt (inv.ids_old.1 j hj)) }
      have grown := start.grow
        (fun k => Policy.strict.applyFencesTickets && holdsOn w s.tickets k)
        (applyKeys w (s.objects.map (tombstone (applied .strict w s p) now))
          (applied .strict w s p) (p.orphans.filter fun n => isOrphan s.orphans n))
      have seen : ∀ j ∈ applyJobs .strict w s p now,
          s.presence j.id.loc = .present j.payload := fun j hj => (keyJobs_spec hj).2.2.1
      exact
        { table := grown.table
          order := grown.order
          own := grown.own
          covered := grown.covered.rows (fun o h => ⟨o, h, rfl⟩) fun l gone => by
            rcases markDeleting_cases seen l with unchanged | ⟨i, was, _⟩
            · exact unchanged.trans gone
            · rw [gone] at was
              cases was }
  | inventoryPublish token now =>
    cases building : s.inventory.building with
    | none => simp [allowed, building] at ok
    | some b =>
      simp only [allowed, building, Bool.and_eq_true, Bool.not_eq_true'] at ok
      simp only [apply, building]
      exact
        { table := sched.table
          order := sched.order
          own := sched.own
          covered := fun j hj live => by
            rw [all_terminal ok.1.2 j hj] at live
            cases live }
  | markComplete id marks errors =>
    simp only [apply]
    split
    · refine sched.still rfl rfl fun o' ho' => ?_
      dsimp only at ho'
      split at ho'
      · obtain ⟨o, ho, rfl⟩ := List.mem_map.mp ho'
        exact ⟨o, ho, by simp⟩
      · exact ⟨o', ho', rfl⟩
    · exact sched
  | reap hash now =>
    exact sched.still rfl rfl fun o' ho' => ⟨o', (List.mem_filter.mp ho').1, rfl⟩
  | upload id etag => simp only [apply]; split <;> first | exact sched | exact sched.still rfl rfl same
  | ticketComplete id now =>
    simp only [apply, settleTicket]; split <;> first | exact sched | exact sched.still rfl rfl same
  | ticketRecover id now =>
    simp only [apply, settleTicket]; split <;> first | exact sched | exact sched.still rfl rfl same
  | ticketAbort id now =>
    simp only [apply]; split <;> first | exact sched | exact sched.still rfl rfl same
  | planCreate id candidates orphans now =>
    simp only [apply]; split <;> first | exact sched | exact sched.still rfl rfl same
  | land id attempt =>
    simp only [apply]; split <;> first | exact sched | exact sched.still rfl rfl same
  | respond id claim answer =>
    simp only [apply]; split <;> first | exact sched | exact sched.still rfl rfl same
  | ticketBegin | ticketPrune | inventoryBegin | inventoryHeartbeat | inventoryScan
  | inventoryFail | inventoryReap | root | markBegin | markFail | acknowledge | planPrune
  | claimPrune | close | receiptPrune | writeOff => exact sched.still rfl rfl same

/-- **Every reachable cache is schedulable.** -/
theorem Sched.reach (valid : tm.job.Valid) (reach : Reachable w tm s) : Sched w tm s := by
  have both : Inv w s ∧ Sched w tm s :=
    Star.invariant (step := Step w tm) (inv := fun s => Inv w s ∧ Sched w tm s)
      (fun _ _ inv step => ⟨inv.1.step step, inv.2.step valid inv.1 step⟩) reach
      ⟨Inv.initial w, Sched.initial w tm⟩
  exact both.2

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

/-- Rewriting rows without raising a measure never raises its total. -/
theorem sum_map_le {α : Type} (μ : α → Nat) (g : α → α) (le : ∀ x, μ (g x) ≤ μ x) :
    ∀ l : List α, ((l.map g).map μ).sum ≤ (l.map μ).sum
  | [] => Nat.le_refl _
  | a :: rest => by
    have tail := sum_map_le μ g le rest
    have head := le a
    simp only [List.map_cons, List.sum_cons]
    omega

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
