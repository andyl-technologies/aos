import Hub.Cache.Liveness

/-!
# Requests and the attempts they belong to

A deletion job's **request** is the pair of the job and its attempt number.
A claim writes the request's receipt, a recorded failure moves the job to
the next attempt, and a reclaim after a vanished worker keeps the attempt,
so the placement sees the same request again. This module states what the
receipts and the job table always agree on, which is what lets a worker that
stays up finish its job (`Hub.Cache.Work`).

## What is maintained

* **A claimed job's request has a receipt.** The claim wrote or reopened it
  in the same transaction, naming the job's payload and marked as possibly
  in flight. Nobody closes it while the job is claimed at that attempt
  (`close` is refused), and nobody deletes it while the job is unfinished
  (`receiptPrune` is refused). So the owner always has a receipt to record
  the placement's answer on, and the request it sent may still land.
* **No receipt is ahead of its job.** A receipt of an unfinished job is for
  the job's current attempt or an earlier one.
* **A waiting job's current request was never sent.** A job that is
  blocked, pending, or waiting to be retried has no receipt for its current
  attempt: a new job has none, and a recorded failure moved the job past
  every receipt it had. The next claim therefore writes a fresh receipt
  with no recorded answer, and an answer recorded for an earlier attempt is
  never mistaken for the new attempt's.

A job created by an apply has the apply's epoch in its identity and every
receipt is for a job of an earlier epoch (`Inv.ids_old`), so a new job never
inherits a receipt.

## What backs it

Nothing new: these are consequences of the guards the protocol already has.
`close` compares the job row's phase and attempt in its own statement,
`receiptPrune` requires the job row to be finished or gone, and both run
under the row lock a claim takes.

## Theorems

* `advances_touch`, `advances_beat`, `advances_complete`, `advances_fail`,
  `advances_lapse`, `advances_abandon`, `advances_release`,
  `advances_cascade`: each row transition of the job protocol keeps a
  claimed job's attempt, and moves a job to a later attempt only by taking
  it out of `claimed`.
* `openReceipt_open`: a claim leaves a receipt for the request, in flight,
  naming the payload.
* `Attempts.initial`, `Attempts.step`, `Attempts.reach`: the three facts hold
  in every reachable state.
* `claimed_receipt`: looking a claimed job's request up finds its receipt,
  in flight and naming the job's payload.
* `waiting_no_receipt`: a waiting job's current request has no receipt.
* `Attempts.still`, `Attempts.rows`, `Attempts.sub`, `Attempts.rewrite`: the
  ways a step that opens no request keeps the invariant.
* `openReceipt_other`, `openReceipt_keeps`: opening a request leaves the
  other receipts.
* `newJob_unclaimed`: a job an apply creates is not claimed.
-/

namespace Hub.Cache

variable [Placements]

open Hub.Job (Phase)

variable {w : World} {tm : Timing} {s : State}

/-! ## The invariant -/

/-- What the receipts and the job table agree on. -/
structure Attempts (s : State) : Prop where
  /-- A claimed job's current request has a receipt that may still land and
  names the job's payload. -/
  sent : ∀ j ∈ s.jobs.jobs, DelJob.claimed j = true →
    ∃ r ∈ s.receipts, r.job = j.id ∧ r.attempt = j.attempt ∧ r.flying = true ∧
      r.expect = j.payload
  /-- No receipt of an unfinished job is for a later attempt than the job's
  current one. -/
  past : ∀ r ∈ s.receipts, ∀ j ∈ s.jobs.jobs, j.id = r.job → j.phase.terminal = false →
    r.attempt ≤ j.attempt
  /-- An unfinished job that is not claimed has no receipt for its current
  attempt. -/
  unsent : ∀ r ∈ s.receipts, ∀ j ∈ s.jobs.jobs, j.id = r.job → j.phase.terminal = false →
    DelJob.claimed j = false → r.attempt < j.attempt

/-- The empty cache has no job and no receipt. -/
theorem Attempts.initial : Attempts State.initial :=
  { sent := fun _ h => nomatch h
    past := fun _ h => nomatch h
    unsent := fun _ h => nomatch h }

/-! ## Row transitions -/

/-- What a row transition does to a job's claim and attempt: it keeps the
identity and the payload; a row claimed afterwards was claimed before, at
the same attempt; an unfinished row was unfinished, at the same attempt or
an earlier one; and an unfinished row that is not claimed afterwards was not
claimed before, at the same attempt, or has moved to a later attempt. -/
structure Advances (g : DelJob → DelJob) : Prop where
  /-- The identity is kept. -/
  id : ∀ x, (g x).id = x.id
  /-- The payload is kept. -/
  payload : ∀ x, (g x).payload = x.payload
  /-- A row claimed afterwards was claimed before, at the same attempt. -/
  claimed : ∀ x, DelJob.claimed (g x) = true →
    DelJob.claimed x = true ∧ (g x).attempt = x.attempt
  /-- A row unfinished afterwards was unfinished before, at no later an
  attempt. -/
  live : ∀ x, (g x).phase.terminal = false →
    x.phase.terminal = false ∧ x.attempt ≤ (g x).attempt
  /-- A row waiting afterwards was waiting before at the same attempt, or
  has moved to a later one. -/
  waiting : ∀ x, (g x).phase.terminal = false → DelJob.claimed (g x) = false →
    (DelJob.claimed x = false ∧ (g x).attempt = x.attempt) ∨ x.attempt < (g x).attempt

/-- A transition restricted to the rows with one identity advances as the
transition does. -/
theorem advances_touch {f : DelJob → DelJob} (adv : Advances f) (id : JobId) :
    Advances (Hub.Job.touch id f) := by
  refine ⟨fun x => ?_, fun x => ?_, fun x => ?_, fun x => ?_, fun x => ?_⟩ <;>
    unfold Hub.Job.touch <;> split
  · exact adv.id x
  · rfl
  · exact adv.payload x
  · rfl
  · exact adv.claimed x
  · exact fun h => ⟨h, rfl⟩
  · exact adv.live x
  · exact fun h => ⟨h, Nat.le_refl _⟩
  · exact adv.waiting x
  · exact fun _ h => .inl ⟨h, rfl⟩

/-- A heartbeat keeps the claim and the attempt. -/
theorem advances_beat (jtm : Hub.Job.Timing) (claim now : Nat) :
    Advances (Hub.Job.beatRow jtm claim now) := by
  refine ⟨fun x => ?_, fun x => ?_, fun x => ?_, fun x => ?_, fun x => ?_⟩ <;>
    unfold Hub.Job.beatRow <;> split
  · split <;> rfl
  · rfl
  · split <;> rfl
  · rfl
  · next hp =>
    split
    · exact fun _ => ⟨by simp [DelJob.claimed, hp], rfl⟩
    · exact fun h => ⟨h, rfl⟩
  · exact fun h => ⟨h, rfl⟩
  · next hp =>
    split
    · exact fun _ => ⟨by simp [hp, Phase.terminal], Nat.le_refl _⟩
    · exact fun h => ⟨h, Nat.le_refl _⟩
  · exact fun h => ⟨h, Nat.le_refl _⟩
  · split
    · intro _ h
      simp [DelJob.claimed] at h
    · exact fun _ h => .inl ⟨h, rfl⟩
  · exact fun _ h => .inl ⟨h, rfl⟩

/-- A completion finishes the row. -/
theorem advances_complete (claim : Nat) (result : Outcome) (now : Nat) :
    Advances (Hub.Job.completeRow claim result now) := by
  refine ⟨fun x => ?_, fun x => ?_, fun x => ?_, fun x => ?_, fun x => ?_⟩ <;>
    unfold Hub.Job.completeRow <;> split
  · rfl
  · rfl
  · rfl
  · rfl
  · intro h
    simp [DelJob.claimed] at h
  · exact fun h => ⟨h, rfl⟩
  · intro h
    simp [Phase.terminal] at h
  · exact fun h => ⟨h, Nat.le_refl _⟩
  · intro h
    simp [Phase.terminal] at h
  · exact fun _ h => .inl ⟨h, rfl⟩

/-- A recorded failure moves the row to its next attempt, out of
`claimed`. -/
theorem advances_fail (jtm : Hub.Job.Timing) (claim now : Nat) :
    Advances (Hub.Job.failRow jtm claim now) := by
  refine ⟨fun x => ?_, fun x => ?_, fun x => ?_, fun x => ?_, fun x => ?_⟩ <;>
    unfold Hub.Job.failRow <;> split
  · split <;> rfl
  · rfl
  · split <;> rfl
  · rfl
  · split <;>
    · intro h
      simp [DelJob.claimed] at h
  · exact fun h => ⟨h, rfl⟩
  · next own =>
    split
    · exact fun _ => ⟨owned_live own, Nat.le_succ _⟩
    · intro h
      simp [Phase.terminal] at h
  · exact fun h => ⟨h, Nat.le_refl _⟩
  · split
    · exact fun _ _ => .inr (Nat.lt_succ_self _)
    · intro h
      simp [Phase.terminal] at h
  · exact fun _ h => .inl ⟨h, rfl⟩

/-- A lapse finishes the row or leaves it alone. -/
theorem advances_lapse (jtm : Hub.Job.Timing) (now : Nat) :
    Advances (Hub.Job.lapseRow jtm now) := by
  refine ⟨fun x => ?_, fun x => ?_, fun x => ?_, fun x => ?_, fun x => ?_⟩ <;>
    unfold Hub.Job.lapseRow <;> split
  · rfl
  · rfl
  · rfl
  · rfl
  · intro h
    simp [DelJob.claimed] at h
  · exact fun h => ⟨h, rfl⟩
  · intro h
    simp [Phase.terminal] at h
  · exact fun h => ⟨h, Nat.le_refl _⟩
  · intro h
    simp [Phase.terminal] at h
  · exact fun _ h => .inl ⟨h, rfl⟩

/-- An abandon finishes the row or leaves it alone. -/
theorem advances_abandon (now : Nat) : Advances (Hub.Job.abandonRow now) := by
  refine ⟨fun x => ?_, fun x => ?_, fun x => ?_, fun x => ?_, fun x => ?_⟩ <;>
    unfold Hub.Job.abandonRow <;> split
  · rfl
  · rfl
  · rfl
  · rfl
  · exact fun h => ⟨h, rfl⟩
  · intro h
    simp [DelJob.claimed] at h
  · exact fun h => ⟨h, Nat.le_refl _⟩
  · intro h
    simp [Phase.terminal] at h
  · exact fun _ h => .inl ⟨h, rfl⟩
  · intro h
    simp [Phase.terminal] at h

/-- A release makes a blocked row pending at the same attempt. -/
theorem advances_release (jobs : List DelJob) : Advances (Hub.Job.releaseRow jobs) := by
  refine ⟨fun x => ?_, fun x => ?_, fun x => ?_, fun x => ?_, fun x => ?_⟩ <;>
    unfold Hub.Job.releaseRow <;> split
  · rfl
  · rfl
  · rfl
  · rfl
  · intro h
    simp [DelJob.claimed] at h
  · exact fun h => ⟨h, rfl⟩
  · next can =>
    refine fun _ => ⟨?_, Nat.le_refl _⟩
    simp only [Hub.Job.releasable, Bool.and_eq_true] at can
    cases hp : x.phase <;> simp [hp, Phase.isBlocked, Phase.terminal] at can ⊢
  · exact fun h => ⟨h, Nat.le_refl _⟩
  · next can =>
    refine fun _ _ => .inl ⟨?_, rfl⟩
    simp only [Hub.Job.releasable, Bool.and_eq_true] at can
    cases hp : x.phase <;> simp [hp, Phase.isBlocked, DelJob.claimed] at can ⊢
  · exact fun _ h => .inl ⟨h, rfl⟩

/-- A cascade finishes the row or leaves it alone. -/
theorem advances_cascade (jobs : List DelJob) (now : Nat) :
    Advances (Hub.Job.cascadeRow jobs now) := by
  refine ⟨fun x => ?_, fun x => ?_, fun x => ?_, fun x => ?_, fun x => ?_⟩ <;>
    unfold Hub.Job.cascadeRow <;> split
  · rfl
  · rfl
  · rfl
  · rfl
  · intro h
    simp [DelJob.claimed] at h
  · exact fun h => ⟨h, rfl⟩
  · intro h
    simp [Phase.terminal] at h
  · exact fun h => ⟨h, Nat.le_refl _⟩
  · intro h
    simp [Phase.terminal] at h
  · exact fun _ h => .inl ⟨h, rfl⟩

/-! ## Preservation -/

/-- A step that leaves the job table and the receipts alone keeps the
agreement. -/
theorem Attempts.still (att : Attempts s) {s' : State} (jobs : s'.jobs = s.jobs)
    (receipts : s'.receipts = s.receipts) : Attempts s' :=
  { sent := by rw [jobs, receipts]; exact att.sent
    past := by rw [jobs, receipts]; exact att.past
    unsent := by rw [jobs, receipts]; exact att.unsent }

/-- A row transition that advances, with the receipts left alone, keeps the
agreement. -/
theorem Attempts.rows (att : Attempts s) {s' : State} {id : JobId} {f : DelJob → DelJob}
    (adv : Advances f) (jobs : s'.jobs = s.jobs.update id f)
    (receipts : s'.receipts = s.receipts) : Attempts s' := by
  have law := advances_touch adv id
  refine ⟨?_, ?_, ?_⟩
  · intro j' hj' claimed
    rw [jobs] at hj'
    obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hj'
    obtain ⟨was, same⟩ := law.claimed j claimed
    obtain ⟨r, hr, job, attempt, rest⟩ := att.sent j hj was
    exact ⟨r, receipts ▸ hr, by rw [law.id]; exact job, by rw [same]; exact attempt,
      by rw [law.payload]; exact rest⟩
  · intro r hr j' hj' named live
    rw [jobs] at hj'
    rw [receipts] at hr
    obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hj'
    obtain ⟨was, le⟩ := law.live j live
    exact Nat.le_trans (att.past r hr j hj (by rw [← law.id]; exact named) was) le
  · intro r hr j' hj' named live waiting
    rw [jobs] at hj'
    rw [receipts] at hr
    obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hj'
    obtain ⟨was, _⟩ := law.live j live
    have named' : j.id = r.job := by rw [← law.id]; exact named
    rcases law.waiting j live waiting with ⟨unclaimed, same⟩ | later
    · rw [same]
      exact att.unsent r hr j hj named' was unclaimed
    · exact Nat.lt_of_le_of_lt (att.past r hr j hj named' was) later

/-- Deleting job rows, with the receipts left alone, keeps the agreement. -/
theorem Attempts.sub (att : Attempts s) {s' : State}
    (jobs : ∀ j ∈ s'.jobs.jobs, j ∈ s.jobs.jobs) (receipts : s'.receipts = s.receipts) :
    Attempts s' :=
  { sent := fun j hj claimed => by
      rw [receipts]
      exact att.sent j (jobs j hj) claimed
    past := fun r hr j hj => att.past r (receipts ▸ hr) j (jobs j hj)
    unsent := fun r hr j hj => att.unsent r (receipts ▸ hr) j (jobs j hj) }

/-- Rewriting receipts without changing which request each records, and
without touching the flight or the expectation of a claimed job's current
receipt, keeps the agreement. -/
theorem Attempts.rewrite (att : Attempts s) {s' : State} {h : Receipt → Receipt}
    (jobs : s'.jobs = s.jobs) (receipts : s'.receipts = s.receipts.map h)
    (keeps : ∀ r, (h r).job = r.job ∧ (h r).attempt = r.attempt)
    (current : ∀ j ∈ s.jobs.jobs, DelJob.claimed j = true → ∀ r ∈ s.receipts, r.job = j.id →
      r.attempt = j.attempt → (h r).flying = r.flying ∧ (h r).expect = r.expect) :
    Attempts s' := by
  refine ⟨?_, ?_, ?_⟩
  · intro j hj claimed
    rw [jobs] at hj
    obtain ⟨r, hr, job, attempt, flying, expect⟩ := att.sent j hj claimed
    obtain ⟨sameFlight, sameExpect⟩ := current j hj claimed r hr job attempt
    exact ⟨h r, receipts ▸ List.mem_map_of_mem hr, (keeps r).1.trans job,
      (keeps r).2.trans attempt, sameFlight.trans flying, sameExpect.trans expect⟩
  · intro r' hr' j hj named live
    rw [receipts] at hr'
    rw [jobs] at hj
    obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hr'
    rw [(keeps r).2]
    exact att.past r hr j hj (named.trans (keeps r).1) live
  · intro r' hr' j hj named live waiting
    rw [receipts] at hr'
    rw [jobs] at hj
    obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hr'
    rw [(keeps r).2]
    exact att.unsent r hr j hj (named.trans (keeps r).1) live waiting

/-- A claim leaves a receipt for the request, in flight and naming the
payload. -/
theorem openReceipt_open (receipts : List Receipt) (id : JobId) (attempt : Nat)
    (expect : Identity) :
    ∃ r ∈ openReceipt receipts id attempt expect, r.job = id ∧ r.attempt = attempt ∧
      r.flying = true ∧ r.expect = expect := by
  unfold openReceipt
  split
  · next has =>
    obtain ⟨old, hold, isFor⟩ := List.any_eq_true.mp has
    have both : old.job = id ∧ old.attempt = attempt := by simpa [Receipt.isFor] using isFor
    refine ⟨_, List.mem_map.mpr ⟨old, hold, rfl⟩, ?_⟩
    simp [isFor, both.1, both.2]
  · exact ⟨_, List.mem_append.mpr (.inr (List.mem_singleton.mpr rfl)), rfl, rfl, rfl, rfl⟩

/-- A receipt that a claim of another job leaves is one that was there. -/
theorem openReceipt_other {receipts : List Receipt} {id : JobId} {attempt : Nat}
    {expect : Identity} {r : Receipt} (mem : r ∈ openReceipt receipts id attempt expect)
    (other : r.job ≠ id) : r ∈ receipts := by
  rcases openReceipt_spec mem with old | ⟨job, _⟩
  · exact old
  · exact absurd job other

/-- A claim keeps every receipt of another job. -/
theorem openReceipt_keeps {receipts : List Receipt} {id : JobId} {attempt : Nat}
    {expect : Identity} {r : Receipt} (mem : r ∈ receipts) (other : r.job ≠ id) :
    r ∈ openReceipt receipts id attempt expect := by
  unfold openReceipt
  split
  · refine List.mem_map.mpr ⟨r, mem, ?_⟩
    have : r.isFor id attempt = false := by simp [Receipt.isFor, other]
    simp [this]
  · exact List.mem_append_left _ mem

/-- A new job is not claimed. -/
theorem newJob_unclaimed (id : JobId) (expect : Identity) (needs : List JobId) :
    DelJob.claimed (newJob id expect needs) = false := by
  cases empty : needs.isEmpty <;> simp [newJob, DelJob.claimed, empty]

/-- **Every step keeps the receipts and the job table in agreement.** -/
theorem Attempts.step {t : State} (inv : Inv w s) (sched : Sched w tm s) (att : Attempts s)
    (step : Step w tm s t) : Attempts t := by
  obtain ⟨e, ok, rfl⟩ := step
  have unique := sched.table.ids_unique
  cases e with
  | job e =>
    cases e with
    | submit id payload needs => simp [allowed, jobAllowed] at ok
    | release id =>
      exact att.rows (advances_release s.jobs.jobs) (jobApply_strict tm s.jobs (.release id)) rfl
    | heartbeat id claim now =>
      exact att.rows (advances_beat tm.job claim now)
        (jobApply_strict tm s.jobs (.heartbeat id claim now)) rfl
    | complete id claim result now =>
      exact att.rows (advances_complete claim result now)
        (jobApply_strict tm s.jobs (.complete id claim result now)) rfl
    | fail id claim now =>
      exact att.rows (advances_fail tm.job claim now)
        (jobApply_strict tm s.jobs (.fail id claim now)) rfl
    | lapse id now =>
      exact att.rows (advances_lapse tm.job now) (jobApply_strict tm s.jobs (.lapse id now)) rfl
    | cascade id now =>
      exact att.rows (advances_cascade s.jobs.jobs now)
        (jobApply_strict tm s.jobs (.cascade id now)) rfl
    | abandon id now =>
      exact att.rows (advances_abandon now) (jobApply_strict tm s.jobs (.abandon id now)) rfl
    | prune id now =>
      refine att.sub (fun j hj => ?_) rfl
      have same : (apply .strict w tm s (.job (.prune id now))).jobs =
          Hub.Job.apply tm.job s.jobs (.prune id now) := jobApply_strict tm s.jobs (.prune id now)
      rw [same] at hj
      exact (List.mem_filter.mp hj).1
    | crash worker =>
      refine att.sub (fun j hj => ?_) rfl
      have same : (apply .strict w tm s (.job (.crash worker))).jobs = s.jobs :=
        jobApply_strict tm s.jobs (.crash worker)
      rw [same] at hj
      exact hj
    | claim id worker now =>
      cases found : s.jobs.find id with
      | none => simp [allowed, jobAllowed, found] at ok
      | some j0 =>
        obtain ⟨hj0, named0⟩ := findJob_some found
        have can : Hub.Job.claimable tm.job now j0 = true := by
          simp only [allowed, jobAllowed, found, Bool.and_eq_true] at ok
          exact ok.1.1.1
        have live0 : j0.phase.terminal = false := by
          cases hp : j0.phase <;> simp [Hub.Job.claimable, hp, Phase.terminal] at can ⊢
        have row : ∀ x ∈ s.jobs.jobs, x.id = id → x = j0 := fun x hx named =>
          Hub.Job.unique_row unique hx hj0 (named.trans named0.symm)
        have jobs : (apply .strict w tm s (.job (.claim id worker now))).jobs =
            s.jobs.update id (Hub.Job.claimRow tm.job worker now) := by
          simp only [apply, found]
          exact jobApply_strict tm s.jobs (.claim id worker now)
        have receipts : (apply .strict w tm s (.job (.claim id worker now))).receipts =
            openReceipt s.receipts id j0.attempt j0.payload := by
          simp only [apply, found]
        have claimedRow : Hub.Job.claimRow tm.job worker now j0 =
            { j0 with phase := .claimed worker (now + tm.job.lease), claims := j0.claims + 1 } := by
          simp [Hub.Job.claimRow, can]
        refine ⟨?_, ?_, ?_⟩
        · intro j' hj' claimed
          rw [jobs] at hj'
          rw [receipts]
          obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hj'
          by_cases named : x.id = id
          · have isRow := row x hx named
            subst isRow
            obtain ⟨r, hr, job, attempt, flying, expect⟩ :=
              openReceipt_open s.receipts id x.attempt x.payload
            refine ⟨r, hr, ?_, ?_, flying, ?_⟩
            · simp [Hub.Job.touch, named, claimedRow, job]
            · simp [Hub.Job.touch, named, claimedRow, attempt]
            · simp [Hub.Job.touch, named, claimedRow, expect]
          · have same : Hub.Job.touch id (Hub.Job.claimRow tm.job worker now) x = x := by
              simp [Hub.Job.touch, named]
            rw [same] at claimed ⊢
            obtain ⟨r, hr, job, rest⟩ := att.sent x hx claimed
            exact ⟨r, openReceipt_keeps hr (by rw [job]; exact named), job, rest⟩
        · intro r hr j' hj' named live
          rw [jobs] at hj'
          rw [receipts] at hr
          obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hj'
          by_cases isId : x.id = id
          · have isRow := row x hx isId
            subst isRow
            have attempt : (Hub.Job.touch id (Hub.Job.claimRow tm.job worker now) x).attempt =
                x.attempt := by
              simp [Hub.Job.touch, isId, claimedRow]
            rw [attempt]
            rcases openReceipt_spec hr with old | ⟨_, same, _⟩
            · exact att.past r old x hx
                (by simpa [Hub.Job.touch, isId, claimedRow] using named) live0
            · exact Nat.le_of_eq same
          · have same : Hub.Job.touch id (Hub.Job.claimRow tm.job worker now) x = x := by
              simp [Hub.Job.touch, isId]
            rw [same] at named live ⊢
            exact att.past r (openReceipt_other hr (by rw [← named]; exact isId)) x hx named live
        · intro r hr j' hj' named live waiting
          rw [jobs] at hj'
          rw [receipts] at hr
          obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hj'
          by_cases isId : x.id = id
          · have isRow := row x hx isId
            subst isRow
            simp [Hub.Job.touch, isId, claimedRow, DelJob.claimed] at waiting
          · have same : Hub.Job.touch id (Hub.Job.claimRow tm.job worker now) x = x := by
              simp [Hub.Job.touch, isId]
            rw [same] at named live waiting ⊢
            exact att.unsent r (openReceipt_other hr (by rw [← named]; exact isId)) x hx named
              live waiting
  | gcApply plan now =>
    cases found : findPlan s.plans plan with
    | none =>
      simp only [apply, found]
      exact att
    | some p =>
      simp only [apply, found]
      have fresh : ∀ j ∈ applyJobs .strict w s p now,
          DelJob.claimed j = false ∧ ∀ r ∈ s.receipts, j.id ≠ r.job := by
        intro j hj
        obtain ⟨before, k, _, made, _⟩ := mem_keyJobs hj
        obtain ⟨q, i, rfl, _⟩ := mem_keyRows made
        refine ⟨?_, fun r hr same => ?_⟩
        · exact newJob_unclaimed _ _ _
        · have old := inv.ids_old.2 r hr
          rw [← same] at old
          exact Nat.lt_irrefl _ old
      refine ⟨?_, ?_, ?_⟩
      · intro j hj claimed
        rcases List.mem_append.mp hj with old | new
        · exact att.sent j old claimed
        · rw [(fresh j new).1] at claimed
          cases claimed
      · intro r hr j hj named live
        rcases List.mem_append.mp hj with old | new
        · exact att.past r hr j old named live
        · exact absurd named ((fresh j new).2 r hr)
      · intro r hr j hj named live waiting
        rcases List.mem_append.mp hj with old | new
        · exact att.unsent r hr j old named live waiting
        · exact absurd named ((fresh j new).2 r hr)
  | respond id claim answer =>
    simp only [apply]
    split
    · refine att.rewrite rfl rfl (fun r => by split <;> exact ⟨rfl, rfl⟩) fun _ _ _ r _ _ _ => ?_
      split <;> exact ⟨rfl, rfl⟩
    · exact att
  | close id attempt =>
    refine att.rewrite rfl rfl (fun r => by split <;> exact ⟨rfl, rfl⟩) fun j hj claimed r hr job at_ => ?_
    split
    · next isFor =>
      have both : r.job = id ∧ r.attempt = attempt := by simpa [Receipt.isFor] using isFor
      have found : s.jobs.find id = some j := by
        have := find_row unique hj
        rwa [← job, both.1] at this
      cases receipt : findReceipt s.receipts id attempt with
      | none => simp [allowed, receipt] at ok
      | some r0 =>
        simp only [allowed, receipt, found, Bool.and_eq_true, Bool.not_eq_true',
          Bool.and_eq_false_iff, decide_eq_false_iff_not] at ok
        rcases ok.2 with unclaimed | other
        · rw [claimed] at unclaimed
          cases unclaimed
        · exact absurd (at_.symm.trans both.2) other
    · exact ⟨rfl, rfl⟩
  | receiptPrune id attempt =>
    refine ⟨?_, fun r hr => att.past r (List.mem_filter.mp hr).1,
      fun r hr => att.unsent r (List.mem_filter.mp hr).1⟩
    intro j hj claimed
    obtain ⟨r, hr, job, at_, rest⟩ := att.sent j hj claimed
    refine ⟨r, List.mem_filter.mpr ⟨hr, ?_⟩, job, at_, rest⟩
    cases isFor : r.isFor id attempt
    · rfl
    · have both : r.job = id ∧ r.attempt = attempt := by simpa [Receipt.isFor] using isFor
      have found : s.jobs.find id = some j := by
        have := find_row unique hj
        rwa [← job, both.1] at this
      have live : j.phase.terminal = false := by
        cases hp : j.phase <;> simp [DelJob.claimed, hp, Phase.terminal] at claimed ⊢
      cases receipt : findReceipt s.receipts id attempt with
      | none => simp [allowed, receipt] at ok
      | some r0 =>
        simp only [allowed, receipt, found, Bool.and_eq_true] at ok
        rw [live] at ok
        exact absurd ok.2 (by simp)
  | upload id etag => simp only [apply]; split <;> first | exact att | exact att.still rfl rfl
  | ticketComplete id now =>
    simp only [apply, settleTicket]; split <;> first | exact att | exact att.still rfl rfl
  | ticketRecover id now =>
    simp only [apply, settleTicket]; split <;> first | exact att | exact att.still rfl rfl
  | ticketAbort id now =>
    simp only [apply]; split <;> first | exact att | exact att.still rfl rfl
  | inventoryPublish token now =>
    simp only [apply]; split <;> first | exact att | exact att.still rfl rfl
  | markComplete id marks errors =>
    simp only [apply]; split <;> first | exact att | exact att.still rfl rfl
  | planCreate id candidates orphans now =>
    simp only [apply]; split <;> first | exact att | exact att.still rfl rfl
  | land id attempt =>
    simp only [apply]; split <;> first | exact att | exact att.still rfl rfl
  | ticketBegin | ticketPrune | inventoryBegin | inventoryHeartbeat | inventoryScan
  | inventoryFail | inventoryReap | root | markBegin | markFail | acknowledge | planPrune
  | claimPrune | reap | writeOff | hold | unhold => exact att.still rfl rfl

/-- **The receipts and the job table agree in every reachable state.** -/
theorem Attempts.reach (valid : tm.job.Valid) (reach : Reachable w tm s) : Attempts s := by
  have all : Inv w s ∧ Sched w tm s ∧ Attempts s :=
    Star.invariant (step := Step w tm) (inv := fun s => Inv w s ∧ Sched w tm s ∧ Attempts s)
      (fun _ _ inv step =>
        ⟨inv.1.step step, inv.2.1.step valid inv.1 step, inv.2.2.step inv.1 inv.2.1 step⟩)
      reach ⟨Inv.initial w, Sched.initial w tm, Attempts.initial⟩
  exact all.2.2

/-! ## Reading it -/

/-- **A claimed job's request has its receipt.** Looking the request up finds
a receipt that may still land and names the job's payload. -/
theorem claimed_receipt (att : Attempts s) (unique : ReceiptsUnique s) {j : DelJob}
    (hj : j ∈ s.jobs.jobs) (claimed : DelJob.claimed j = true) :
    ∃ r, findReceipt s.receipts j.id j.attempt = some r ∧ r ∈ s.receipts ∧ r.job = j.id ∧
      r.attempt = j.attempt ∧ r.flying = true ∧ r.expect = j.payload := by
  obtain ⟨r, hr, job, attempt, flying, expect⟩ := att.sent j hj claimed
  have found := find_own_receipt unique hr
  rw [job, attempt] at found
  exact ⟨r, found, hr, job, attempt, flying, expect⟩

/-- **A waiting job's current request was never sent.** No receipt records
it, so the claim that sends it writes a fresh one. -/
theorem waiting_no_receipt (att : Attempts s) {j : DelJob} (hj : j ∈ s.jobs.jobs)
    (live : j.phase.terminal = false) (waiting : DelJob.claimed j = false) :
    ∀ r ∈ s.receipts, r.isFor j.id j.attempt = false := by
  intro r hr
  cases isFor : r.isFor j.id j.attempt
  · rfl
  · have both : r.job = j.id ∧ r.attempt = j.attempt := by simpa [Receipt.isFor] using isFor
    have lt := att.unsent r hr j hj both.1.symm live waiting
    rw [both.2] at lt
    exact absurd lt (Nat.lt_irrefl _)

end Hub.Cache
