import Hub.Cache.Worked

/-!
# A worker that stays up finishes its job

`Hub.Cache.deletion_can_drain` shows deletion always ends, by the path on
which every worker crashes: every claim expires and every job is recorded
dead with a leak record. This module proves the other path. From every
reachable state there is a run of workers and the scheduler alone in which
every job that still can succeed does succeed, with the bytes gone from the
placement, the presence row `missing`, and the location's quota charge
returned.

## What a worker does

The owner of a claimed job sent a conditional delete naming the job's
payload. `Hub.Cache.Attempts` shows its receipt exists and may still land.
The stored object under the job's key is the payload or nothing
(`Hub.Cache.job_store`): the presence row says so, and no upload may have changed the
key because a ticket on it would be fenced against the job. So:

1. the request lands (`land`) and the location is empty, or it already was;
2. the owner records the placement's answer (`respond`): `deleted`, or
   `notFound` when the reviewed version was already absent;
3. the owner records success (`complete`), in the same transaction that
   records the location missing and returns its charge.

Before that, a blocked job whose prerequisites all succeeded is released
and a pending or retrying job is claimed. `Hub.Cache.claim_accepted` shows
the claim is never refused.

## Which jobs can succeed

Not every job can: a job behind a dead prerequisite is recorded dead, and a
job whose owner already recorded a refusal for its last attempt has no
attempt left. `Runnable` names a set of jobs that can all succeed together:
each is succeeded, or is unfinished, `fit`, and has all its prerequisites in
the set. A job is `fit` unless it is claimed and the placement's recorded
answer for its current request is a refusal with no attempt or claim left
for another. A job with such an answer and attempts left is failed and
claimed again; the new attempt's receipt is fresh, so the old answer is not
read as the new attempt's.

The run works on the first unfinished job of the table, whose prerequisites
are all finished. A job in the set is driven to success. A job outside it is
handled as in `Hub.Cache.drain_step`: released, cascaded, reclaimed, or
lapsed. Either way the total `effort` falls.

## What the run changes

`Worked` (`Hub.Cache.Worked`) is the frame: everything but the job table, the receipts, the leak
records, the store, the presence rows, and the quota ledger is exactly as it
was; the store only loses objects; a presence row only becomes `missing`;
no location's charge rises; and a job that succeeded during the run has its
location `Cleared`.

## Theorems

* `work_step`: **with a job unfinished, workers and the scheduler lower the
  total effort and keep every runnable job runnable.**
* `jobs_can_succeed`: **every runnable job succeeds**, from every reachable
  state, by steps of workers and the scheduler alone.
* `succeeded_cleared`: a job that was unfinished and has succeeded left its
  location empty, recorded missing, and uncharged.
* `healthy_deletion_drains`: with no dead job and every job fit, deletion
  drains with every job succeeded and every location cleared.
* `claim_progress`, `answer_progress`: the claim and the answer of one job
  are progress.
-/

namespace Hub.Cache

variable [Placements]

open Hub.Job (Phase)

variable {w : World} {tm : Timing} {s : State}

/-! ## One job, one step forward -/

/-- What one stretch of work achieves: the total effort is lower, the set is
still runnable, and the frame holds. -/
def Progress (w : World) (tm : Timing) (good : List JobId) (s : State) : Prop :=
  ∃ t, Star (AutoStep w tm) s t ∧ backlog tm.job t.jobs.jobs < backlog tm.job s.jobs.jobs ∧
    Runnable tm t good ∧ Worked s t

/-- **A claim of a started job moves the work forward.** The claim is
accepted, the effort falls, and if the job was waiting, its new request has
a fresh receipt, so the job is fit. -/
theorem claim_progress (valid : tm.job.Valid) (reach : Reachable w tm s) {good : List JobId}
    (runnable : Runnable tm s good) {j : DelJob} (hj : j ∈ s.jobs.jobs) {now : Nat}
    (can : Hub.Job.claimable tm.job now j = true) (started : Hub.Job.released j = true)
    (waiting : j.id ∈ good → DelJob.claimed j = false) : Progress w tm good s := by
  have inv := Inv.reach reach
  have sched := Sched.reach valid reach
  have att := Attempts.reach valid reach
  have found := find_row sched.table.ids_unique hj
  have live : j.phase.terminal = false := by
    cases hp : j.phase <;> simp [Hub.Job.claimable, hp, Phase.terminal] at can ⊢
  have claimedRow : Hub.Job.claimRow tm.job 0 now j =
      { j with phase := .claimed 0 (now + tm.job.lease), claims := j.claims + 1 } := by
    simp [Hub.Job.claimRow, can]
  have jobs : (apply .strict w tm s (.job (.claim j.id 0 now))).jobs =
      s.jobs.update j.id (Hub.Job.claimRow tm.job 0 now) := by
    simp only [apply, found]
    exact jobApply_strict tm s.jobs (.claim j.id 0 now)
  have receipts : (apply .strict w tm s (.job (.claim j.id 0 now))).receipts =
      openReceipt s.receipts j.id j.attempt j.payload := by
    simp only [apply, found]
  have law := Hub.Job.claimRow_lawful valid s.jobs.jobs 0 now
  refine ⟨_, .single ⟨.job (.claim j.id 0 now), rfl, claim_accepted inv sched hj can started 0, rfl⟩,
    ?_, ?_, ?_⟩
  · rw [jobs]
    exact backlog_lt hj (fun x => (effort_kept tm.job s.jobs.jobs x).2.2.1 0 now)
      ((effort_lowered tm.job s.jobs.jobs j).2.2.1 0 now can)
  · refine runnable.rows jobs law.id law.needs
      (fun x done => by rw [law.settled x (Hub.Job.terminal_of_succeeded done)]; exact done)
      (fun x _ other => ?_) (fun x hx named listed _ _ => .inr ?_)
    · rw [receipts]
      unfold fit
      rw [findReceipt_open_other s.receipts j.attempt j.payload x.attempt other]
    · have isRow : x = j := Hub.Job.unique_row sched.table.ids_unique hx hj named
      subst isRow
      refine ⟨by rw [claimedRow]; rfl, ?_⟩
      rw [receipts, claimedRow]
      unfold fit
      simp only
      rw [findReceipt_open_new x.payload (waiting_no_receipt att hx live (waiting listed))]
  · refine Worked.of_rows ?_ jobs ?_ ?_ ?_ law.id
      fun x done => (no_result tm.job s.jobs.jobs x).1 0 now done
    all_goals simp only [apply, found]

/-- The owner of a claimed job whose location is empty and whose request has
no recorded answer records one and completes the job. -/
theorem answer_progress (valid : tm.job.Valid) (reach : Reachable w tm s) {good : List JobId}
    (runnable : Runnable tm s good) {j : DelJob} (hj : j ∈ s.jobs.jobs)
    (claimed : DelJob.claimed j = true) {r : Receipt}
    (receipt : findReceipt s.receipts j.id j.attempt = some r) (answered : r.response = none)
    (empty : s.store j.id.loc = none) : Progress w tm good s := by
  have sched := Sched.reach valid reach
  have found := find_row sched.table.ids_unique hj
  have own : Hub.Job.owned j.claims j = true := by
    cases hp : j.phase <;> simp [DelJob.claimed, hp, Hub.Job.owned] at claimed ⊢
  -- The owner records the placement's answer.
  let s1 : State := { s with receipts := respondReceipt s.receipts j.id j.attempt .notFound }
  have eq1 : apply .strict w tm s (.respond j.id j.claims .notFound) = s1 := by
    simp only [apply, found, s1]
  have step1 : AutoStep w tm s s1 := by
    refine ⟨.respond j.id j.claims .notFound, rfl, ?_, eq1.symm⟩
    simp [allowed, found, own, receipt, answered, truthful, empty]
  have receipt1 : findReceipt s1.receipts j.id j.attempt =
      some { r with response := some .notFound } := findReceipt_respond .notFound receipt
  -- The owner records success.
  have law := Hub.Job.completeRow_lawful (tm := tm.job) s.jobs.jobs j.claims Outcome.notFound 0
  have step2 : AutoStep w tm s1 (apply .strict w tm s1 (.job (.complete j.id j.claims .notFound 0))) := by
    refine ⟨_, rfl, ?_, rfl⟩
    have has : Hub.Job.Allowed tm.job s1.jobs (.complete j.id j.claims .notFound 0) :=
      ⟨j, hj, rfl, own⟩
    have found1 : s1.jobs.find j.id = some j := found
    simp [allowed, jobAllowed, found1, own, receipt1, Outcome.gone, has]
  have jobs : (apply .strict w tm s1 (.job (.complete j.id j.claims .notFound 0))).jobs =
      s.jobs.update j.id (Hub.Job.completeRow j.claims .notFound 0) :=
    jobApply_strict tm s.jobs (.complete j.id j.claims .notFound 0)
  have done : Hub.Job.completeRow j.claims Outcome.notFound 0 j =
      { j with phase := .succeeded .notFound, finished := some 0,
               recorded := j.claims :: j.recorded } := by
    simp [Hub.Job.completeRow, own]
  refine ⟨_, .tail (.single step1) step2, ?_, ?_, ?_⟩
  · rw [jobs]
    refine backlog_lt hj (effort_complete tm.job j.claims .notFound 0) ?_
    rw [done]
    cases hp : j.phase <;> simp [DelJob.claimed, hp] at claimed
    simp [effort, hp]
  · refine runnable.rows jobs law.id law.needs
      (fun x done' => by rw [law.settled x (Hub.Job.terminal_of_succeeded done')]; exact done')
      (fun x _ other => ?_) (fun x hx named _ _ _ => .inl ?_)
    · show fit tm.job (respondReceipt s.receipts j.id j.attempt .notFound) x = _
      unfold fit
      rw [findReceipt_respond_other s.receipts j.attempt .notFound x.attempt other]
    · have isRow : x = j := Hub.Job.unique_row sched.table.ids_unique hx hj named
      subst isRow
      rw [done]
      rfl
  · refine ⟨rfl, fun l => .inl rfl, fun l => ?_, fun l => ?_, fun j' hj' => ?_⟩
    · by_cases here : l = j.id.loc
      · refine .inr ?_
        show (if l = j.id.loc then Pres.missing else s.presence l) = _
        simp [here]
      · refine .inl ?_
        show (if l = j.id.loc then Pres.missing else s.presence l) = _
        simp [here]
    · exact chargeAt_filter_le _ l s.ledger
    · rw [jobs] at hj'
      obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hj'
      refine ⟨x, hx, ?_, fun succeeded => ?_⟩
      · unfold Hub.Job.touch
        split
        · exact (law.id x).symm
        · rfl
      · by_cases named : x.id = j.id
        · refine .inr ?_
          have at_ : (Hub.Job.touch j.id (Hub.Job.completeRow j.claims Outcome.notFound 0) x).id.loc =
              j.id.loc := by
            have row : Hub.Job.touch j.id (Hub.Job.completeRow j.claims Outcome.notFound 0) x =
                Hub.Job.completeRow j.claims Outcome.notFound 0 x := by
              simp [Hub.Job.touch, named]
            rw [row, law.id, named]
          rw [at_]
          refine ⟨empty, ?_, chargeAt_discharge s.ledger j.id.loc⟩
          show (if j.id.loc = j.id.loc then Pres.missing else s.presence j.id.loc) = _
          simp
        · refine .inl ?_
          simpa [Hub.Job.touch, named] using succeeded

/-- **With a job unfinished, workers and the scheduler move the work
forward**: the total effort falls, every runnable job stays runnable, and
nothing outside the frame changes. The run works on the first unfinished
job. If the job is in the runnable set it is released, claimed, or driven to
success by its owner; otherwise it is released, cascaded, reclaimed, or
lapsed. -/
theorem work_step (valid : tm.job.Valid) (reach : Reachable w tm s) {good : List JobId}
    (runnable : Runnable tm s good) (busy : anyLive s.jobs.jobs = true) : Progress w tm good s := by
  have inv := Inv.reach reach
  have sched := Sched.reach valid reach
  have att := Attempts.reach valid reach
  have unique := sched.table.ids_unique
  obtain ⟨j, hj, live, ready⟩ := first_unfinished sched.order sched.own busy
  have wf := sched.table.wf j hj
  have found := find_row unique hj
  have isRow : ∀ x ∈ s.jobs.jobs, x.id = j.id → x = j := fun x hx named =>
    Hub.Job.unique_row unique hx hj named
  -- A row transition on the job with the receipts left alone.
  have plain : ∀ (e : JobEvent) (f : DelJob → DelJob), (Event.job e).operator = false →
      allowed .strict w tm s (.job e) = true →
      (apply .strict w tm s (.job e)).jobs = s.jobs.update j.id f →
      (apply .strict w tm s (.job e)).receipts = s.receipts →
      ({ apply .strict w tm s (.job e) with
          store := s.store, presence := s.presence, ledger := s.ledger, used := s.used,
          jobs := s.jobs, receipts := s.receipts, leaks := s.leaks } : State) = s →
      (apply .strict w tm s (.job e)).store = s.store →
      (apply .strict w tm s (.job e)).presence = s.presence →
      (apply .strict w tm s (.job e)).ledger = s.ledger →
      Hub.Job.Lawful tm.job s.jobs.jobs f →
      (∀ x, (f x).phase.isSucceeded = true → x.phase.isSucceeded = true) →
      (∀ x, effort tm.job (f x) ≤ effort tm.job x) → effort tm.job (f j) < effort tm.job j →
      (j.id ∈ good → (f j).phase.terminal = false ∧ DelJob.claimed (f j) = false) →
      Progress w tm good s := by
    intro e f auto ok jobs receipts frame store presence ledger law noResult le lt mine
    refine ⟨_, .single ⟨.job e, auto, ok, rfl⟩, ?_, ?_, ?_⟩
    · rw [jobs]
      exact backlog_lt hj le lt
    · refine runnable.rows jobs law.id law.needs
        (fun x done => by rw [law.settled x (Hub.Job.terminal_of_succeeded done)]; exact done)
        (fun x _ _ => by rw [receipts]) (fun x hx named listed _ _ => .inr ?_)
      rw [isRow x hx named]
      obtain ⟨alive, waiting⟩ := mine listed
      refine ⟨alive, ?_⟩
      unfold fit
      cases hp : (f j).phase <;> simp [DelJob.claimed, hp] at waiting ⊢
    · exact Worked.of_rows frame jobs store presence ledger law.id noResult
  cases hp : j.phase with
  | succeeded result => simp [hp, Phase.terminal] at live
  | dead reason => simp [hp, Phase.terminal] at live
  | pending =>
    refine claim_progress valid reach runnable hj (now := 0) ?_ (by simp [Hub.Job.released, hp])
      fun _ => by simp [DelJob.claimed, hp]
    have attempts := valid.attempts_pos
    have cover := valid.claims_cover
    simp only [Hub.Job.Wf, hp] at wf
    simp only [Hub.Job.claimable, hp, Bool.and_true, decide_eq_true_eq]
    omega
  | retry after =>
    refine claim_progress valid reach runnable hj (now := after) ?_
      (by simp [Hub.Job.released, hp]) fun _ => by simp [DelJob.claimed, hp]
    simp only [Hub.Job.Wf, hp] at wf
    simp only [Hub.Job.claimable, hp, Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨wf.2.2.2.1, Nat.le_refl _⟩
  | blocked =>
    cases sup : Hub.Job.supplied s.jobs.jobs j with
    | true =>
      have can : Hub.Job.releasable s.jobs.jobs j = true := by
        simp [Hub.Job.releasable, hp, Phase.isBlocked, sup]
      have row : Hub.Job.releaseRow s.jobs.jobs j = { j with phase := .pending } := by
        simp [Hub.Job.releaseRow, can]
      refine plain (.release j.id) (Hub.Job.releaseRow s.jobs.jobs) rfl ?_
        (jobApply_strict tm s.jobs (.release j.id)) rfl rfl rfl rfl rfl
        (Hub.Job.releaseRow_lawful s.jobs.jobs)
        (fun x h => (no_result tm.job s.jobs.jobs x).2.2.2.2.2.1 h)
        (fun x => (effort_kept tm.job s.jobs.jobs x).1)
        ((effort_lowered tm.job s.jobs.jobs j).1 can) fun _ => by rw [row]; exact ⟨rfl, rfl⟩
      simp only [allowed, jobAllowed, Policy.strict, ite_true, decide_eq_true_eq]
      exact ⟨j, hj, rfl, can⟩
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
      -- A job behind a dead prerequisite is in no runnable set.
      have outside : j.id ∉ good := by
        intro listed
        obtain ⟨x, hx, named, state⟩ := runnable j.id listed
        rw [isRow x hx named] at state
        rcases state with done | ⟨_, _, needs⟩
        · simp [hp, Phase.isSucceeded] at done
        · obtain ⟨y, hy, same, state'⟩ := runnable k.id (needs k.id hn)
          rw [Hub.Job.unique_row unique hy hk same] at state'
          rcases state' with done | ⟨alive, _⟩
          · rw [unsupplied] at done
            cases done
          · rw [finished] at alive
            cases alive
      refine plain (.cascade j.id 0) (Hub.Job.cascadeRow s.jobs.jobs 0) rfl ?_
        (jobApply_strict tm s.jobs (.cascade j.id 0)) rfl rfl rfl rfl rfl
        (Hub.Job.cascadeRow_lawful s.jobs.jobs 0)
        (fun x h => (no_result tm.job s.jobs.jobs x).2.2.2.2.2.2 0 h)
        (fun x => (effort_kept tm.job s.jobs.jobs x).2.1 0)
        ((effort_lowered tm.job s.jobs.jobs j).2.1 0 can) fun listed => absurd listed outside
      simp only [allowed, jobAllowed, decide_eq_true_eq]
      exact ⟨j, hj, rfl, can⟩
  | claimed owner expires =>
    have claimed : DelJob.claimed j = true := by simp [DelJob.claimed, hp]
    have own : Hub.Job.owned j.claims j = true := by simp [Hub.Job.owned, hp]
    obtain ⟨r, receipt, hr, rjob, rattempt, flying, expect⟩ :=
      claimed_receipt att (ReceiptsUnique.reach reach) hj claimed
    by_cases listed : j.id ∈ good
    · -- The job can succeed: its owner drives it there.
      have fits : fit tm.job s.receipts j = true := by
        obtain ⟨x, hx, named, state⟩ := runnable j.id listed
        rw [isRow x hx named] at state
        rcases state with done | ⟨_, fits, _⟩
        · simp [hp, Phase.isSucceeded] at done
        · exact fits
      cases answered : r.response with
      | none =>
        rcases job_store inv hj live with empty | stored
        · exact answer_progress valid reach runnable hj claimed receipt answered empty
        · -- The request lands first.
          let s1 : State := { s with store := s.store.condDelete true j.id.loc r.expect }
          have eq1 : apply .strict w tm s (.land j.id j.attempt) = s1 := by
            simp only [apply, receipt, s1]
            rfl
          have step1 : AutoStep w tm s s1 :=
            ⟨.land j.id j.attempt, rfl, by simp [allowed, receipt, flying], eq1.symm⟩
          have empty1 : s1.store j.id.loc = none := by
            show s.store.condDelete true j.id.loc r.expect j.id.loc = none
            rw [condDelete_exact, stored, expect]
            simp
          have reach1 : Reachable w tm s1 := .tail reach step1.step
          have worked1 : Worked s s1 :=
            Worked.of_store rfl rfl (fun l => by
              show s.store.condDelete true j.id.loc r.expect l = s.store l ∨ _
              by_cases here : l = j.id.loc
              · exact .inr (here ▸ empty1)
              · exact .inl (condDelete_other _ _ _ here)) rfl rfl
          obtain ⟨t, run, less, runnable', worked⟩ :=
            answer_progress (s := s1) valid reach1 (runnable.receipts rfl fun _ _ _ h => h) hj
              claimed receipt answered empty1
          exact ⟨t, Star.head step1 run, less, runnable', worked1.trans worked⟩
      | some answer =>
        cases gone : answer.gone with
        | true =>
          -- The answer is already recorded: the owner records success.
          have empty : s.store j.id.loc = none :=
            rjob ▸ inv.responded_gone r hr ⟨answer, answered, gone⟩ ⟨j, hj, rjob.symm, live⟩
          have law := Hub.Job.completeRow_lawful (tm := tm.job) s.jobs.jobs j.claims answer 0
          have done : Hub.Job.completeRow j.claims answer 0 j =
              { j with phase := .succeeded answer, finished := some 0,
                       recorded := j.claims :: j.recorded } := by
            simp [Hub.Job.completeRow, own]
          have jobs : (apply .strict w tm s (.job (.complete j.id j.claims answer 0))).jobs =
              s.jobs.update j.id (Hub.Job.completeRow j.claims answer 0) :=
            jobApply_strict tm s.jobs (.complete j.id j.claims answer 0)
          refine ⟨_, .single ⟨.job (.complete j.id j.claims answer 0), rfl, ?_, rfl⟩, ?_, ?_, ?_⟩
          · have has : Hub.Job.Allowed tm.job s.jobs (.complete j.id j.claims answer 0) :=
              ⟨j, hj, rfl, own⟩
            simp [allowed, jobAllowed, found, own, receipt, answered, gone, has]
          · rw [jobs]
            refine backlog_lt hj (effort_complete tm.job j.claims answer 0) ?_
            rw [done]
            simp [effort, hp]
          · refine runnable.rows jobs law.id law.needs
              (fun x done' => by
                rw [law.settled x (Hub.Job.terminal_of_succeeded done')]; exact done')
              (fun x _ _ => rfl) (fun x hx named _ _ _ => .inl ?_)
            rw [isRow x hx named, done]
            rfl
          · refine ⟨rfl, fun l => .inl rfl, fun l => ?_, fun l => ?_, fun j' hj' => ?_⟩
            · by_cases here : l = j.id.loc
              · refine .inr ?_
                show (if l = j.id.loc then Pres.missing else s.presence l) = _
                simp [here]
              · refine .inl ?_
                show (if l = j.id.loc then Pres.missing else s.presence l) = _
                simp [here]
            · exact chargeAt_filter_le _ l s.ledger
            · rw [jobs] at hj'
              obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hj'
              refine ⟨x, hx, ?_, fun succeeded => ?_⟩
              · unfold Hub.Job.touch
                split
                · exact (law.id x).symm
                · rfl
              · by_cases named : x.id = j.id
                · refine .inr ?_
                  have at_ : (Hub.Job.touch j.id (Hub.Job.completeRow j.claims answer 0) x).id.loc =
                      j.id.loc := by
                    have row : Hub.Job.touch j.id (Hub.Job.completeRow j.claims answer 0) x =
                        Hub.Job.completeRow j.claims answer 0 x := by
                      simp [Hub.Job.touch, named]
                    rw [row, law.id, named]
                  rw [at_]
                  refine ⟨empty, ?_, chargeAt_discharge s.ledger j.id.loc⟩
                  show (if j.id.loc = j.id.loc then Pres.missing else s.presence j.id.loc) = _
                  simp
                · refine .inl ?_
                  simpa [Hub.Job.touch, named] using succeeded
        | false =>
          -- A recorded refusal: the owner records the failure and the job is
          -- claimed again for its next attempt.
          have budget : j.attempt + 1 < tm.job.maxAttempts ∧ j.claims < tm.job.maxClaims := by
            simpa [fit, hp, receipt, answered, gone] using fits
          have law := Hub.Job.failRow_lawful (tm := tm.job) s.jobs.jobs j.claims 0
          have failed : Hub.Job.failRow tm.job j.claims 0 j =
              { j with phase := .retry (0 + Hub.Job.backoff tm.job (j.attempt + 1)),
                       attempt := j.attempt + 1 } := by
            simp [Hub.Job.failRow, own, budget]
          have jobs : (apply .strict w tm s (.job (.fail j.id j.claims 0))).jobs =
              s.jobs.update j.id (Hub.Job.failRow tm.job j.claims 0) :=
            jobApply_strict tm s.jobs (.fail j.id j.claims 0)
          have step1 : AutoStep w tm s (apply .strict w tm s (.job (.fail j.id j.claims 0))) := by
            refine ⟨_, rfl, ?_, rfl⟩
            have has : Hub.Job.Allowed tm.job s.jobs (.fail j.id j.claims 0) := ⟨j, hj, rfl, own⟩
            simp [allowed, jobAllowed, found, own, receipt, answered, gone, has]
          have reach1 : Reachable w tm _ := Star.tail reach step1.step
          have member : Hub.Job.failRow tm.job j.claims 0 j ∈
              (apply .strict w tm s (.job (.fail j.id j.claims 0))).jobs.jobs := by
            rw [jobs]
            refine List.mem_map.mpr ⟨j, hj, ?_⟩
            simp [Hub.Job.touch]
          have runnable1 : Runnable tm (apply .strict w tm s (.job (.fail j.id j.claims 0))) good := by
            refine runnable.rows jobs law.id law.needs
              (fun x done' => by
                rw [law.settled x (Hub.Job.terminal_of_succeeded done')]; exact done')
              (fun x _ _ => rfl) (fun x hx named _ _ _ => .inr ?_)
            rw [isRow x hx named, failed]
            exact ⟨rfl, rfl⟩
          have worked1 : Worked s (apply .strict w tm s (.job (.fail j.id j.claims 0))) :=
            Worked.of_rows rfl jobs rfl rfl rfl law.id
              fun x done' => (no_result tm.job s.jobs.jobs x).2.2.1 j.claims 0 done'
          obtain ⟨t, run, less, runnable', worked⟩ :=
            claim_progress valid reach1 runnable1 member
              (now := 0 + Hub.Job.backoff tm.job (j.attempt + 1))
              (by rw [failed]; simp [Hub.Job.claimable, budget.2])
              (by rw [failed]; rfl) (fun _ => by rw [failed]; rfl)
          refine ⟨t, Star.head step1 run, Nat.lt_of_lt_of_le less ?_, runnable', worked1.trans worked⟩
          rw [jobs]
          exact backlog_le s.jobs.jobs j.id (effort_fail tm.job j.claims 0)
    · -- The job is in no runnable set: reclaim it, or record it dead.
      by_cases left : j.claims < tm.job.maxClaims
      · refine claim_progress valid reach runnable hj (now := expires) ?_
          (by simp [Hub.Job.released, hp]) fun inGood => absurd inGood listed
        simp only [Hub.Job.claimable, hp, Bool.and_eq_true, decide_eq_true_eq]
        exact ⟨left, Nat.le_refl _⟩
      · have can : Hub.Job.lapsedOut tm.job expires j = true := by
          simp only [Hub.Job.lapsedOut, hp, Bool.and_eq_true, decide_eq_true_eq]
          omega
        refine plain (.lapse j.id expires) (Hub.Job.lapseRow tm.job expires) rfl ?_
          (jobApply_strict tm s.jobs (.lapse j.id expires)) rfl rfl rfl rfl rfl
          (Hub.Job.lapseRow_lawful s.jobs.jobs expires)
          (fun x h => (no_result tm.job s.jobs.jobs x).2.2.2.1 expires h)
          (fun x => (effort_kept tm.job s.jobs.jobs x).2.2.2 expires)
          ((effort_lowered tm.job s.jobs.jobs j).2.2.2 expires can) fun inGood => absurd inGood listed
        simp only [allowed, jobAllowed, decide_eq_true_eq]
        exact ⟨j, hj, rfl, can⟩

/-! ## The run -/

/-- **Every runnable job succeeds.** From every reachable state, steps of
workers and the scheduler alone reach a state with no unfinished job in
which every job of a runnable set has succeeded. Nothing outside the frame
changes, and every job that succeeded during the run left its location
cleared. -/
theorem jobs_can_succeed (valid : tm.job.Valid) (reach : Reachable w tm s) {good : List JobId}
    (runnable : Runnable tm s good) :
    ∃ t, Star (AutoStep w tm) s t ∧ anyLive t.jobs.jobs = false ∧ Worked s t ∧
      ∀ id ∈ good, ∃ j ∈ t.jobs.jobs, j.id = id ∧ j.phase.isSucceeded = true := by
  obtain ⟨t, runs, ⟨_, runnable', worked⟩, zero⟩ :=
    drain (step := Star (AutoStep w tm))
      (fun t => Reachable w tm t ∧ Runnable tm t good ∧ Worked s t)
      (fun t => backlog tm.job t.jobs.jobs)
      (fun t kept positive => by
        have busy : anyLive t.jobs.jobs = true := by
          cases quiet : anyLive t.jobs.jobs
          · rw [backlog_zero.mpr quiet] at positive
            cases positive
          · rfl
        obtain ⟨u, run, less, runnable', worked⟩ := work_step valid kept.1 kept.2.1 busy
        exact ⟨u, run, ⟨Star.trans kept.1 (auto_run run), runnable', kept.2.2.trans worked⟩, less⟩)
      _ s (Nat.le_refl _) ⟨reach, runnable, Worked.refl s⟩
  have quiet := backlog_zero.mp zero
  refine ⟨t, star_join runs, quiet, worked, fun id hid => ?_⟩
  obtain ⟨j, hj, named, state⟩ := runnable' id hid
  refine ⟨j, hj, named, ?_⟩
  rcases state with done | ⟨alive, _⟩
  · exact done
  · rw [all_terminal quiet j hj] at alive
    cases alive

/-- **A job that was unfinished and has succeeded left nothing behind.** Its
location is empty, recorded missing, and charged nothing. -/
theorem succeeded_cleared (unique : s.jobs.jobs.Pairwise fun a b => a.id ≠ b.id) {t : State}
    (worked : Worked s t) {j : DelJob} (hj : j ∈ s.jobs.jobs) (live : j.phase.terminal = false)
    {j' : DelJob} (hj' : j' ∈ t.jobs.jobs) (named : j'.id = j.id)
    (done : j'.phase.isSucceeded = true) : Cleared t j.id.loc := by
  obtain ⟨x, hx, same, fate⟩ := worked.rows j' hj'
  rw [Hub.Job.unique_row unique hx hj (same.trans named)] at fate
  rcases fate done with before | cleared
  · cases hp : j.phase <;> simp [hp, Phase.terminal, Phase.isSucceeded] at live before
  · exact named ▸ cleared

/-- **A healthy deletion phase drains with the bytes gone.** From a reachable
state with no dead job, in which no claimed job has a recorded refusal it
cannot retry, workers and the scheduler finish every job: no job is left
unfinished, every job has succeeded, and every location a job was working on
is empty, recorded missing, and charged nothing. -/
theorem healthy_deletion_drains (valid : tm.job.Valid) (reach : Reachable w tm s)
    (healthy : ∀ j ∈ s.jobs.jobs, j.phase.isDead = false ∧ fit tm.job s.receipts j = true) :
    ∃ t, Star (AutoStep w tm) s t ∧ anyLive t.jobs.jobs = false ∧ Worked s t ∧
      (∀ j ∈ t.jobs.jobs, j.phase.isSucceeded = true) ∧
      ∀ j ∈ s.jobs.jobs, j.phase.terminal = false → Cleared t j.id.loc := by
  have table := (Sched.reach valid reach).table
  obtain ⟨t, run, quiet, worked, done⟩ :=
    jobs_can_succeed valid reach (runnable_all table healthy)
  refine ⟨t, run, quiet, worked, fun j' hj' => ?_, fun j hj live => ?_⟩
  · obtain ⟨j, hj, same, _⟩ := worked.rows j' hj'
    obtain ⟨x, hx, named, succeeded⟩ := done j.id (List.mem_map_of_mem hj)
    have unique' := (Sched.reach valid (Star.trans reach (auto_run run))).table.ids_unique
    rw [Hub.Job.unique_row unique' hx hj' (named.trans same)] at succeeded
    exact succeeded
  · obtain ⟨x, hx, named, succeeded⟩ := done j.id (List.mem_map_of_mem hj)
    exact succeeded_cleared table.ids_unique worked hj live hx named succeeded

end Hub.Cache
