import Hub.Cache.Accounting

/-!
# The deletion job table stays schedulable

What holds of the deletion job table in every reachable state, so that no
job is ever left where no step applies. `Hub.Cache.Drain` uses it to drive
every job to a terminal state.

## The invariant

`Sched` says four things of the table:

* it satisfies the job protocol's own invariant (`Hub.Job.Inv`): identities
  are unique, prerequisites exist, rows are well formed;
* a job's prerequisites are rows created before it (`order`), so the first
  unfinished job of the table has only finished prerequisites;
* no job is its own prerequisite;
* `Covered`: for an unfinished job and every catalogued store path that
  needs the job's key, the store path's narinfo on the job's placement is
  recorded missing, or one of the job's prerequisites is clearing it and has
  not succeeded. This is the claim-time condition of the job, met or being
  worked on. A pending job's prerequisites all succeeded, so for it every
  such narinfo is missing and its claim is accepted.

## Why an apply keeps it

An apply creates the jobs of one key on every placement, one placement at a
time (`Table.rows`), and the jobs of a list of keys in order
(`Table.grow`), each against the table that already holds the earlier ones.
A new job's prerequisites are therefore rows that exist; the rows added for
the same key are at other placements, so none of them targets the new job's
location; and the job is created only where its key is clear, which is
`Covered` for it. The argument is the same for any number of placements.

## Theorems

* `Sched.initial`, `Sched.step`, `Sched.reach`: the scheduling invariant
  holds in every reachable state.
* `no_result`, `Covered.update`, `Covered.rows`, `Sched.still`,
  `Sched.update`, `Table.add`, `Table.rows`, `Table.grow`: the lemmas the
  statements above are assembled from.
-/

namespace Hub.Cache

variable [Placements]

open Hub.Job (Phase)

variable {w : World} {tm : Timing} {s : State}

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
  -- One placement at a time: the rows already added for this key are at
  -- other placements, so none of them targets the next row's location.
  have fold : ∀ ps : List Placement, ps.Nodup → ∀ extra : List DelJob,
      (∀ x ∈ extra, ∀ p ∈ ps, x.id.loc ≠ ⟨p, k⟩) →
      Table jtm w objects presence epoch (acc ++ extra) →
      Table jtm w objects presence epoch
        (acc ++ extra ++ ps.filterMap (keyRow w objects presence epoch true held acc k)) := by
    intro ps
    induction ps with
    | nil => exact fun _ extra _ t => by simpa using t
    | cons p rest ih =>
      intro nodup extra apart tx
      obtain ⟨fresh, nodupRest⟩ := List.nodup_cons.mp nodup
      cases made : keyRow w objects presence epoch true held acc k p with
      | none =>
        rw [List.filterMap_cons_none made]
        exact ih nodupRest extra (fun x hx q hq => apart x hx q (List.mem_cons_of_mem _ hq)) tx
      | some j =>
        obtain ⟨free, at_, add⟩ := fact p j made
        have one := add (acc ++ extra) tx (fun x hx => List.mem_append_left _ hx) (by
          intro x hx live
          rcases List.mem_append.mp hx with old | new
          · exact free x old live
          · exact apart x new p List.mem_cons_self)
        have next := ih nodupRest (extra ++ [j]) (by
          intro x hx q hq
          rcases List.mem_append.mp hx with old | new
          · exact apart x old q (List.mem_cons_of_mem _ hq)
          · rw [List.mem_singleton.mp new, at_]
            intro same
            have isP : p = q := congrArg Loc.placement same
            exact fresh (isP ▸ hq)) (by simpa [List.append_assoc] using one)
        rw [List.filterMap_cons_some made]
        simpa [List.append_assoc] using next
  simpa [keyRows] using
    fold Placement.all Placement.nodup_all [] (fun _ h => nomatch h) (by simpa using t)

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
  | claimPrune | close | receiptPrune | writeOff | hold | unhold => exact sched.still rfl rfl same

/-- **Every reachable cache is schedulable.** -/
theorem Sched.reach (valid : tm.job.Valid) (reach : Reachable w tm s) : Sched w tm s := by
  have both : Inv w s ∧ Sched w tm s :=
    Star.invariant (step := Step w tm) (inv := fun s => Inv w s ∧ Sched w tm s)
      (fun _ _ inv step => ⟨inv.1.step step, inv.2.step valid inv.1 step⟩) reach
      ⟨Inv.initial w, Sched.initial w tm⟩
  exact both.2

end Hub.Cache
