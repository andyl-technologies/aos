import Hub.Cache.Attempts
import Hub.Cache.Leak

/-!
# What a deletion worker's steps change

The vocabulary `Hub.Cache.Work` drives jobs to success with: what is stored
under an unfinished job's key, what a claim and an answer do to a request's
receipt, the frame every worker step stays inside, the jobs that can
succeed, and how a worker's steps lower the measure of work left.

## What is stored under a job's key

The stored object under an unfinished job's key is the job's payload or
nothing (`job_store`): the presence row says so, and no upload may have
changed the key because a ticket on it would be fenced against the job.

## The frame

`Worked` is what a run of workers and the scheduler changes: everything but
the job table, the receipts, the leak records, the store, the presence rows,
and the quota ledger is exactly as it was; the store only loses objects; a
presence row only becomes `missing`; no location's charge rises; and a job
that succeeded during the run has its location `Cleared`: nothing stored,
recorded missing, charged nothing.

## Which jobs can succeed

`Runnable` names a set of jobs that can all succeed together: each is
succeeded, or is unfinished, `fit`, and has all its prerequisites in the
set. A job is `fit` unless it is claimed and the placement's recorded answer
for its current request is a refusal with no attempt or claim left for
another.

## Theorems

* `job_store`: an unfinished job's location holds the job's payload or
  nothing.
* `findReceipt_map`, `findReceipt_open_other`, `findReceipt_open_new`,
  `findReceipt_respond`, `findReceipt_respond_other`: what a claim and an
  answer do to a request's receipt, and that an answer leaves the other
  requests.
* `Worked.refl`, `Worked.trans`: the frame composes.
* `Worked.cleared`, `Worked.of_rows`, `Worked.of_store`: a cleared location
  stays cleared, and the two kinds of worker step are work.
* `Runnable.nil`, `runnable_all`: the empty set is runnable; so is the whole
  table when no job is dead and every job is fit.
* `Runnable.rows`, `Runnable.receipts`: a runnable set stays runnable under
  a row change that keeps it fit and under a change to other requests.
* `backlog_lt`, `backlog_le`, `effort_complete`, `effort_fail`: how a
  worker's steps lower the measure.
-/

namespace Hub.Cache

variable [Placements]

open Hub.Job (Phase)

variable {w : World} {tm : Timing} {s : State}

/-! ## What is stored under a job's key -/

/-- **An unfinished job's location holds the job's payload or nothing.** The
presence row is `deleting` the payload or `missing`, and it is true of the
store because no ticket may have changed the key: a ticket on the key would
be fenced against the job. -/
theorem job_store (inv : Inv w s) {j : DelJob} (hj : j ∈ s.jobs.jobs)
    (live : j.phase.terminal = false) :
    s.store j.id.loc = none ∨ s.store j.id.loc = some j.payload := by
  have clean : dirtyOn s.tickets j.id.loc.key = false :=
    clean_of_not_held fun t ht holds key =>
      inv.fence t ht holds j.id.loc.key (by rw [← key]; exact Ticket.guards_self w t)
        (.inl ⟨j, hj, live, rfl⟩)
  have agrees := inv.presence_exact j.id.loc clean
  rcases inv.job_presence j hj live with deleting | missing
  · rw [deleting] at agrees
    exact agrees
  · rw [missing] at agrees
    exact .inl agrees

/-! ## Receipts -/

/-- Rewriting receipts without changing whether each records a request, and
leaving the request's own receipt alone, does not change what looking the
request up finds. -/
theorem findReceipt_map {id : JobId} {attempt : Nat} {h : Receipt → Receipt}
    (keeps : ∀ r, (h r).isFor id attempt = r.isFor id attempt)
    (fixes : ∀ r, r.isFor id attempt = true → h r = r) :
    ∀ receipts : List Receipt, findReceipt (receipts.map h) id attempt = findReceipt receipts id attempt
  | [] => rfl
  | x :: rest => by
    have ih := findReceipt_map keeps fixes rest
    simp only [findReceipt, List.map_cons, List.find?_cons] at ih ⊢
    rw [keeps x]
    cases isFor : x.isFor id attempt
    · exact ih
    · simp [fixes x isFor]

/-- A claim does not change the receipt of any request of another job. -/
theorem findReceipt_open_other (receipts : List Receipt) {id other : JobId} (attempt : Nat)
    (expect : Identity) (at_ : Nat) (apart : other ≠ id) :
    findReceipt (openReceipt receipts id attempt expect) other at_ =
      findReceipt receipts other at_ := by
  unfold openReceipt
  split
  · refine findReceipt_map (fun r => ?_) (fun r isFor => ?_) receipts
    · split <;> rfl
    · have both : r.job = other ∧ r.attempt = at_ := by simpa [Receipt.isFor] using isFor
      have : r.isFor id attempt = false := by simp [Receipt.isFor, both.1, apart]
      simp [this]
  · simp only [findReceipt, List.find?_append]
    have : (Receipt.isFor other at_
        { job := id, attempt := attempt, expect := expect, flying := true, response := none }) =
          false := by
      simp [Receipt.isFor, Ne.symm apart]
    simp [this]

/-- A claim of a request that has no receipt writes one with no recorded
answer. -/
theorem findReceipt_open_new {receipts : List Receipt} {id : JobId} {attempt : Nat}
    (expect : Identity) (absent : ∀ r ∈ receipts, r.isFor id attempt = false) :
    findReceipt (openReceipt receipts id attempt expect) id attempt =
      some { job := id, attempt := attempt, expect := expect, flying := true, response := none } := by
  have unrecorded : receipts.any (Receipt.isFor id attempt) = false := by
    simpa [List.any_eq_false] using absent
  have unfound : receipts.find? (Receipt.isFor id attempt) = none := by
    simpa [List.find?_eq_none] using absent
  simp [openReceipt, unrecorded, findReceipt, List.find?_append, unfound, Receipt.isFor]

/-- Recording an answer for a request puts it on the request's receipt. -/
theorem findReceipt_respond {id : JobId} {attempt : Nat} (answer : Outcome) {r : Receipt} :
    ∀ {receipts : List Receipt}, findReceipt receipts id attempt = some r →
      findReceipt (respondReceipt receipts id attempt answer) id attempt =
        some { r with response := some answer }
  | [], found => nomatch found
  | x :: rest, found => by
    simp only [findReceipt, respondReceipt, List.map_cons, List.find?_cons] at found ⊢
    cases isFor : x.isFor id attempt
    · simp only [isFor] at found
      have ih := findReceipt_respond answer (receipts := rest) found
      simp only [findReceipt, respondReceipt] at ih
      simp [isFor, ih]
    · simp only [isFor, Option.some.injEq] at found
      subst found
      have still : Receipt.isFor id attempt { x with response := some answer } = true := isFor
      simp [still]

/-- Recording an answer for one job's request leaves every other job's
receipts as they were. -/
theorem findReceipt_respond_other (receipts : List Receipt) {id other : JobId} (attempt : Nat)
    (answer : Outcome) (at_ : Nat) (apart : other ≠ id) :
    findReceipt (respondReceipt receipts id attempt answer) other at_ =
      findReceipt receipts other at_ := by
  refine findReceipt_map (fun r => ?_) (fun r isFor => ?_) receipts
  · split <;> rfl
  · have both : r.job = other ∧ r.attempt = at_ := by simpa [Receipt.isFor] using isFor
    have : r.isFor id attempt = false := by simp [Receipt.isFor, both.1, apart]
    simp [this]

/-! ## The frame -/

/-- A location with nothing stored, recorded missing, and charged nothing. -/
def Cleared (s : State) (l : Loc) : Prop :=
  s.store l = none ∧ s.presence l = .missing ∧ chargeAt s.ledger l = 0

/-- What a run of deletion workers and the scheduler leaves alone. -/
structure Worked (s t : State) : Prop where
  /-- Everything but the store, the presence rows, the ledger, the committed
  counter, the job table, the receipts, and the leak records is unchanged. -/
  frame : { t with store := s.store, presence := s.presence, ledger := s.ledger, used := s.used,
                   jobs := s.jobs, receipts := s.receipts, leaks := s.leaks } = s
  /-- The store only loses objects. -/
  store : ∀ l, t.store l = s.store l ∨ t.store l = none
  /-- A presence row only becomes `missing`. -/
  presence : ∀ l, t.presence l = s.presence l ∨ t.presence l = .missing
  /-- No location's charge rises. -/
  ledger : ∀ l, chargeAt t.ledger l ≤ chargeAt s.ledger l
  /-- Every job is one that was there, and one that has succeeded had
  succeeded already or has its location cleared. -/
  rows : ∀ j' ∈ t.jobs.jobs, ∃ j ∈ s.jobs.jobs, j.id = j'.id ∧
    (j'.phase.isSucceeded = true → j.phase.isSucceeded = true ∨ Cleared t j'.id.loc)

/-- Doing nothing changes nothing. -/
theorem Worked.refl (s : State) : Worked s s :=
  { frame := rfl
    store := fun _ => .inl rfl
    presence := fun _ => .inl rfl
    ledger := fun _ => Nat.le_refl _
    rows := fun j hj => ⟨j, hj, rfl, .inl⟩ }

/-- A cleared location stays cleared. -/
theorem Worked.cleared {t : State} (worked : Worked s t) {l : Loc} (was : Cleared s l) :
    Cleared t l := by
  obtain ⟨empty, missing, free⟩ := was
  refine ⟨?_, ?_, ?_⟩
  · rcases worked.store l with same | gone
    · exact same.trans empty
    · exact gone
  · rcases worked.presence l with same | gone
    · exact same.trans missing
    · exact gone
  · have := worked.ledger l
    omega

/-- Two runs in a row. -/
theorem Worked.trans {t u : State} (first : Worked s t) (second : Worked t u) : Worked s u := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · have step := second.frame
    show ({ ({ u with store := t.store, presence := t.presence, ledger := t.ledger,
                      used := t.used, jobs := t.jobs, receipts := t.receipts,
                      leaks := t.leaks } : State) with
            store := s.store, presence := s.presence, ledger := s.ledger, used := s.used,
            jobs := s.jobs, receipts := s.receipts, leaks := s.leaks } : State) = s
    rw [step]
    exact first.frame
  · intro l
    rcases second.store l with same | gone
    · rw [same]
      exact first.store l
    · exact .inr gone
  · intro l
    rcases second.presence l with same | gone
    · rw [same]
      exact first.presence l
    · exact .inr gone
  · exact fun l => Nat.le_trans (second.ledger l) (first.ledger l)
  · intro j'' hj''
    obtain ⟨j', hj', id', done'⟩ := second.rows j'' hj''
    obtain ⟨j, hj, id0, done0⟩ := first.rows j' hj'
    refine ⟨j, hj, id0.trans id', fun succeeded => ?_⟩
    rcases done' succeeded with before | cleared
    · rcases done0 before with first' | cleared
      · exact .inl first'
      · exact .inr (id' ▸ second.cleared cleared)
    · exact .inr cleared

/-- A row transition that keeps identities and records no result, with the
store, the presence rows, and the ledger left alone, is within the frame. -/
theorem Worked.of_rows {t : State} {id : JobId} {f : DelJob → DelJob}
    (frame : { t with store := s.store, presence := s.presence, ledger := s.ledger,
                      used := s.used, jobs := s.jobs, receipts := s.receipts,
                      leaks := s.leaks } = s)
    (jobs : t.jobs = s.jobs.update id f) (store : t.store = s.store)
    (presence : t.presence = s.presence) (ledger : t.ledger = s.ledger)
    (ids : ∀ x, (f x).id = x.id)
    (noResult : ∀ x, (f x).phase.isSucceeded = true → x.phase.isSucceeded = true) :
    Worked s t :=
  { frame := frame
    store := fun l => .inl (by rw [store])
    presence := fun l => .inl (by rw [presence])
    ledger := fun l => by rw [ledger]; exact Nat.le_refl _
    rows := fun j' hj' => by
      rw [jobs] at hj'
      obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hj'
      refine ⟨j, hj, ?_, fun succeeded => .inl ?_⟩
      · unfold Hub.Job.touch
        split
        · exact (ids j).symm
        · rfl
      · unfold Hub.Job.touch at succeeded
        split at succeeded
        · exact noResult j succeeded
        · exact succeeded }

/-- A step that leaves the job table, the presence rows, and the ledger
alone, and only removes objects, is within the frame. -/
theorem Worked.of_store {t : State}
    (frame : { t with store := s.store, presence := s.presence, ledger := s.ledger,
                      used := s.used, jobs := s.jobs, receipts := s.receipts,
                      leaks := s.leaks } = s)
    (jobs : t.jobs = s.jobs) (store : ∀ l, t.store l = s.store l ∨ t.store l = none)
    (presence : t.presence = s.presence) (ledger : t.ledger = s.ledger) : Worked s t :=
  { frame := frame
    store := store
    presence := fun l => .inl (by rw [presence])
    ledger := fun l => by rw [ledger]; exact Nat.le_refl _
    rows := fun j hj => ⟨j, jobs ▸ hj, rfl, .inl⟩ }

/-! ## Jobs that can succeed -/

/-- Whether a job can still succeed as far as its own row goes: it is not
claimed with a recorded refusal for its current request and no attempt or
claim left for another. -/
def fit (jtm : Hub.Job.Timing) (receipts : List Receipt) (j : DelJob) : Bool :=
  match j.phase with
  | .claimed _ _ =>
    match findReceipt receipts j.id j.attempt with
    | some r =>
      match r.response with
      | some answer =>
        answer.gone ||
          (decide (j.attempt + 1 < jtm.maxAttempts) && decide (j.claims < jtm.maxClaims))
      | none => true
    | none => true
  | _ => true

/-- A set of jobs that can all succeed: each is succeeded, or is unfinished
and fit with every prerequisite in the set. -/
def Runnable (tm : Timing) (s : State) (good : List JobId) : Prop :=
  ∀ id ∈ good, ∃ j ∈ s.jobs.jobs, j.id = id ∧
    (j.phase.isSucceeded = true ∨
      (j.phase.terminal = false ∧ fit tm.job s.receipts j = true ∧ ∀ n ∈ j.needs, n ∈ good))

/-- The empty set is runnable. -/
theorem Runnable.nil (tm : Timing) (s : State) : Runnable tm s [] :=
  fun _ h => nomatch h

/-- **With no dead job and every job fit, the whole table is runnable.** -/
theorem runnable_all (table : Hub.Job.Inv tm.job s.jobs)
    (healthy : ∀ j ∈ s.jobs.jobs, j.phase.isDead = false ∧ fit tm.job s.receipts j = true) :
    Runnable tm s (s.jobs.jobs.map (·.id)) := by
  intro id hid
  obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hid
  refine ⟨j, hj, rfl, ?_⟩
  obtain ⟨alive, fits⟩ := healthy j hj
  cases done : j.phase.isSucceeded
  · refine .inr ⟨?_, fits, fun n hn => ?_⟩
    · cases hp : j.phase <;> simp [hp, Phase.isDead, Phase.isSucceeded, Phase.terminal] at alive done ⊢
    · obtain ⟨k, hk, rfl⟩ := table.needs_exist j hj n hn
      exact List.mem_map_of_mem hk
  · exact .inl rfl

/-- A row transition on one job keeps a set runnable, if it leaves finished
rows and other jobs' receipts alone and leaves the job itself succeeded or
unfinished and fit whenever the job is in the set. -/
theorem Runnable.rows {good : List JobId} (runnable : Runnable tm s good) {t : State}
    {id : JobId} {f : DelJob → DelJob} (jobs : t.jobs = s.jobs.update id f)
    (ids : ∀ x, (f x).id = x.id) (needs : ∀ x, (f x).needs = x.needs)
    (settled : ∀ x, x.phase.isSucceeded = true → (f x).phase.isSucceeded = true)
    (others : ∀ x ∈ s.jobs.jobs, x.id ≠ id → fit tm.job t.receipts x = fit tm.job s.receipts x)
    (mine : ∀ x ∈ s.jobs.jobs, x.id = id → id ∈ good → x.phase.terminal = false →
      fit tm.job s.receipts x = true →
      (f x).phase.isSucceeded = true ∨
        ((f x).phase.terminal = false ∧ fit tm.job t.receipts (f x) = true)) :
    Runnable tm t good := by
  intro n hn
  obtain ⟨j, hj, named, state⟩ := runnable n hn
  have member : Hub.Job.touch id f j ∈ t.jobs.jobs := by
    rw [jobs]
    exact List.mem_map_of_mem hj
  by_cases here : j.id = id
  · have row : Hub.Job.touch id f j = f j := by simp [Hub.Job.touch, here]
    refine ⟨_, member, by rw [row, ids]; exact named, ?_⟩
    rw [row]
    rcases state with done | ⟨live, fits, listed⟩
    · exact .inl (settled j done)
    · rcases mine j hj here (here ▸ named ▸ hn) live fits with done | ⟨live', fits'⟩
      · exact .inl done
      · exact .inr ⟨live', fits', by rw [needs]; exact listed⟩
  · have row : Hub.Job.touch id f j = j := by simp [Hub.Job.touch, here]
    refine ⟨_, member, by rw [row]; exact named, ?_⟩
    rw [row]
    exact state.imp_right fun ⟨live, fits, listed⟩ =>
      ⟨live, by rw [others j hj here]; exact fits, listed⟩

/-- A step that leaves the job table alone keeps a set runnable, if every
unfinished fit job is still fit. -/
theorem Runnable.receipts {good : List JobId} (runnable : Runnable tm s good) {t : State}
    (jobs : t.jobs = s.jobs)
    (fits : ∀ x ∈ s.jobs.jobs, x.phase.terminal = false → fit tm.job s.receipts x = true →
      fit tm.job t.receipts x = true) : Runnable tm t good := by
  intro n hn
  obtain ⟨j, hj, named, state⟩ := runnable n hn
  exact ⟨j, jobs ▸ hj, named, state.imp_right fun ⟨live, fit', listed⟩ =>
    ⟨live, fits j hj live fit', listed⟩⟩

/-! ## The effort of the steps a worker takes -/

/-- Lowering one row's effort without raising another's lowers the total. -/
theorem backlog_lt {jtm : Hub.Job.Timing} {jobs : List DelJob} {j : DelJob} (hj : j ∈ jobs)
    {f : DelJob → DelJob} (le : ∀ x, effort jtm (f x) ≤ effort jtm x)
    (lt : effort jtm (f j) < effort jtm j) :
    backlog jtm (jobs.map (Hub.Job.touch j.id f)) < backlog jtm jobs :=
  sum_map_lt (effort jtm) _ (effort_touch le j.id) hj (by simpa [Hub.Job.touch] using lt)

/-- A row transition that raises no row's effort does not raise the
total. -/
theorem backlog_le {jtm : Hub.Job.Timing} (jobs : List DelJob) (id : JobId) {f : DelJob → DelJob}
    (le : ∀ x, effort jtm (f x) ≤ effort jtm x) :
    backlog jtm (jobs.map (Hub.Job.touch id f)) ≤ backlog jtm jobs :=
  sum_map_le (effort jtm) _ (effort_touch le id) jobs

/-- Recording success leaves a row no effort. -/
theorem effort_complete (jtm : Hub.Job.Timing) (claim : Nat) (result : Outcome) (now : Nat)
    (x : DelJob) : effort jtm (Hub.Job.completeRow claim result now x) ≤ effort jtm x := by
  unfold Hub.Job.completeRow
  split
  · simp [effort]
  · exact Nat.le_refl _

/-- Recording a failure does not raise a row's effort. -/
theorem effort_fail (jtm : Hub.Job.Timing) (claim now : Nat) (x : DelJob) :
    effort jtm (Hub.Job.failRow jtm claim now x) ≤ effort jtm x := by
  unfold Hub.Job.failRow
  split
  · next own =>
    simp only [Hub.Job.owned] at own
    cases hp : x.phase <;> simp [hp] at own
    split <;> simp [effort, hp]
  · exact Nat.le_refl _

end Hub.Cache
