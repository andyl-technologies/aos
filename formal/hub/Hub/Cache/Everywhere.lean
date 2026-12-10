import Hub.Cache.Residual

/-!
# Collection reaches every placement, or says where it did not

A collection removes a store path from every placement that holds it. The
bytes go one location at a time, and any one of those deletions can be given
up. This module says that no location is forgotten on the way: a location an
apply marked for deletion is always accounted for, on every placement, until
an inventory looks at it again.

## The statement

An apply marks the presence row of every location it creates a job for as
`deleting` (`apply_marks_deleting`), on each placement where the inventory
saw the key (`Hub.Cache.sweep_cover` says which those are: every placement
that holds an applied narinfo, and every placement that holds an archive
whose sharers are all tombstoned). From then on, in every reachable state
(`deleting_followed`), a location whose presence row is `deleting`

* has an unfinished deletion job, or
* has an open leak record, or
* is empty and charged nothing, or
* is under a ticket that may have written its key since.

The row stays `deleting` until the job records success, which makes it
`missing`, or until the next publication rewrites it from what the scan
observed. So a collection deletes on every placement, or leaves a recorded
leak for each location it could not clear; the one way a leak record goes
away with the row still `deleting` is an operator's write-off, which is
accepted only when the location is empty, and that is the third case. The
fourth case is an upload that reuses the key after the deletion ended: its
ticket holds until an inventory covers it, and that inventory rewrites the
row.

Nothing here depends on the number of placements. A placement on which the
deletion was given up does not hold back the others: each location has its
own job, and `Hub.Cache.jobs_can_succeed` drives every job that can succeed
to success whatever happens to the rest.

## Theorems

* `job_fate`: a step on the job table leaves an unfinished job unfinished,
  or is its completion, or leaves a leak record at its location.
* `Followed.initial`, `Followed.still`, `Followed.settle`, `Followed.rows`,
  `Followed.step`, `Followed.reach`: the invariant holds in every reachable
  state.
* `deleting_followed`: **a location marked for deletion has an unfinished
  job, a leak record, nothing stored and nothing charged, or an upload on
  its key.**
* `apply_marks_deleting`: an apply marks every location it creates a job
  for.
* `given_up_leaves_leak`: a location marked for deletion that still holds
  its object, with no job left and no upload on its key, has a leak record.
-/

namespace Hub.Cache

variable [Placements]

open Hub.Job (Phase)

variable {w : World} {tm : Timing} {s : State}

/-! ## What becomes of an unfinished job -/

/-- **A step on the job table never loses an unfinished job silently.**
After any step of a worker, the scheduler, or an operator, a job that was
unfinished is still unfinished, or the step is its completion, or the step
left a leak record at its location. -/
theorem job_fate (e : JobEvent) (notSubmit : isSubmit e = false) {x : DelJob}
    (hx : x ∈ s.jobs.jobs) (live : x.phase.terminal = false) :
    (∃ x' ∈ (jobApply .strict tm s.jobs e).jobs, x'.phase.terminal = false ∧ x'.id = x.id) ∨
      (∃ claim result now, e = .complete x.id claim result now) ∨
      ∃ y ∈ recordLeaks s.leaks (jobLeaks tm.job s.jobs.jobs e), y.job.loc = x.id.loc := by
  -- A row transition that finishes nothing keeps the job unfinished.
  have kept : ∀ (id : JobId) (f : DelJob → DelJob), Keeps f →
      (∀ y, (f y).phase.terminal = true → y.phase.terminal = true) →
      (jobApply .strict tm s.jobs e).jobs = s.jobs.jobs.map (Hub.Job.touch id f) →
      ∃ x' ∈ (jobApply .strict tm s.jobs e).jobs, x'.phase.terminal = false ∧ x'.id = x.id := by
    intro id f keeps stays rows
    refine ⟨Hub.Job.touch id f x, by rw [rows]; exact List.mem_map_of_mem hx, ?_,
      (keeps_touch keeps id x).1⟩
    cases after : (Hub.Job.touch id f x).phase.terminal with
    | false => rfl
    | true =>
      unfold Hub.Job.touch at after
      split at after
      · rw [stays x after] at live
        cases live
      · rw [after] at live
        cases live
  -- A step that can make a job dead keeps it unfinished or records the leak.
  have died : (jobApply .strict tm s.jobs e).jobs =
        s.jobs.jobs.map (deathRow tm.job s.jobs.jobs e) →
      (∀ y ∈ jobLeaks tm.job s.jobs.jobs e,
        y ∈ recordLeaks s.leaks (jobLeaks tm.job s.jobs.jobs e)) →
      (∃ x' ∈ (jobApply .strict tm s.jobs e).jobs, x'.phase.terminal = false ∧ x'.id = x.id) ∨
        (∃ claim result now, e = .complete x.id claim result now) ∨
        ∃ y ∈ recordLeaks s.leaks (jobLeaks tm.job s.jobs.jobs e), y.job.loc = x.id.loc := by
    intro rows written
    cases after : (deathRow tm.job s.jobs.jobs e x).phase.terminal with
    | false =>
      exact .inl ⟨_, by rw [rows]; exact List.mem_map_of_mem hx, after,
        (keeps_death tm.job s.jobs.jobs e x).1⟩
    | true =>
      rcases (dies_recorded tm.job s.jobs.jobs e x).2 after with was | ⟨reason, dead⟩
      · rw [was] at live
        cases live
      · have alive : x.phase.isDead = false := by
          cases hp : x.phase <;> simp [hp, Phase.terminal, Phase.isDead] at live ⊢
        refine .inr (.inr ⟨⟨x.id, x.payload.size, reason⟩, written _ ?_, rfl⟩)
        exact List.mem_filterMap.mpr ⟨x, hx, by simp [leakRow, dead, alive]⟩
  cases e with
  | submit => cases notSubmit
  | release id =>
    exact .inl (kept id _ (keeps_release s.jobs.jobs) (stays_live tm.job s.jobs.jobs · |>.1)
      (by rw [jobApply_strict]; rfl))
  | claim id worker now =>
    exact .inl (kept id _ (keeps_claim tm.job worker now)
      (fun y => (stays_live tm.job s.jobs.jobs y).2.1 worker now) (by rw [jobApply_strict]; rfl))
  | heartbeat id claim now =>
    exact .inl (kept id _ (keeps_beat tm.job claim now)
      (fun y => (stays_live tm.job s.jobs.jobs y).2.2 claim now) (by rw [jobApply_strict]; rfl))
  | complete id claim result now =>
    by_cases named : x.id = id
    · exact .inr (.inl ⟨claim, result, now, by rw [named]⟩)
    · have same : Hub.Job.touch id (Hub.Job.completeRow claim result now) x = x := by
        simp [Hub.Job.touch, named]
      refine .inl ⟨x, ?_, live, rfl⟩
      rw [jobApply_strict]
      exact same ▸ List.mem_map_of_mem hx
  | fail id claim now =>
    exact died (by rw [jobApply_strict]; rfl) fun _ h => mem_recordLeaks_new h
  | lapse id now => exact died (by rw [jobApply_strict]; rfl) fun _ h => mem_recordLeaks_new h
  | cascade id now => exact died (by rw [jobApply_strict]; rfl) fun _ h => mem_recordLeaks_new h
  | abandon id now => exact died (by rw [jobApply_strict]; rfl) fun _ h => mem_recordLeaks_new h
  | prune id now =>
    refine .inl ⟨x, ?_, live, rfl⟩
    rw [jobApply_strict]
    exact List.mem_filter.mpr ⟨hx, by simp [Hub.Job.prunable, live]⟩
  | crash worker =>
    refine .inl ⟨x, ?_, live, rfl⟩
    rw [jobApply_strict]
    exact hx

/-! ## The invariant -/

/-- What accounts for a location marked for deletion: an unfinished job for
it, an open leak record naming it, nothing stored and nothing charged, or a
ticket that may have written its key since. -/
def Pending (s : State) (l : Loc) : Prop :=
  (∃ j ∈ s.jobs.jobs, j.phase.terminal = false ∧ j.id.loc = l) ∨
    (∃ x ∈ s.leaks, x.job.loc = l) ∨
    (s.store l = none ∧ chargeAt s.ledger l = 0) ∨
    dirtyOn s.tickets l.key = true

/-- Every location whose presence row is `deleting` is accounted for. -/
def Followed (s : State) : Prop :=
  ∀ l i, s.presence l = .deleting i → Pending s l

/-- An empty cache has marked nothing for deletion. -/
theorem Followed.initial : Followed State.initial :=
  fun _ _ h => nomatch h

/-- A step that changes none of the presence rows, the jobs, the leak
records, the store, or the ledger, and leaves every key some ticket may
have changed still so, keeps the invariant. -/
theorem Followed.still (fol : Followed s) {s' : State} (presence : s'.presence = s.presence)
    (jobs : s'.jobs = s.jobs) (leaks : s'.leaks = s.leaks) (store : s'.store = s.store)
    (ledger : s'.ledger = s.ledger)
    (dirty : ∀ k, dirtyOn s.tickets k = true → dirtyOn s'.tickets k = true) : Followed s' := by
  intro l i marked
  rw [presence] at marked
  unfold Pending
  rw [jobs, leaks, store, ledger]
  rcases fol l i marked with job | leak | empty | changed
  · exact .inl job
  · exact .inr (.inl leak)
  · exact .inr (.inr (.inl empty))
  · exact .inr (.inr (.inr (dirty _ changed)))

/-- Settling an active ticket keeps the invariant: a location that was empty
has no bytes written under the ticket, so its charge does not change. -/
theorem Followed.settle (ex : Exact s) (fol : Followed s) {t0 : Ticket} (ht0 : t0 ∈ s.tickets)
    (act : t0.active = true) {s' : State} {f : Ticket → Ticket} {attempt : Nat}
    (settles : Settles attempt f) (tickets : s'.tickets = s.tickets.map f)
    (store : s'.store = s.store)
    (ledger : s'.ledger =
      if t0.written then recharge s.ledger ⟨t0.placement, t0.key⟩ t0.size else s.ledger)
    (jobs : s'.jobs = s.jobs) (leaks : s'.leaks = s.leaks)
    (presence : s'.presence = s.presence) : Followed s' := by
  intro l i marked
  rw [presence] at marked
  unfold Pending
  rw [jobs, leaks, store]
  rcases fol l i marked with job | leak | ⟨empty, zero⟩ | changed
  · exact .inl job
  · exact .inr (.inl leak)
  · refine .inr (.inr (.inl ⟨empty, ?_⟩))
    rw [ledger]
    cases wr : t0.written with
    | false => simpa using zero
    | true =>
      have apart : (⟨t0.placement, t0.key⟩ : Loc) ≠ l := by
        intro here
        obtain ⟨i0, stored, _⟩ := ex.sized t0 ht0 act wr
        rw [here, empty] at stored
        cases stored
      simp only [ite_true]
      rw [chargeAt_recharge_ne s.ledger t0.size apart]
      exact zero
  · exact .inr (.inr (.inr (by rw [tickets]; exact dirtyOn_settle settles changed)))

/-- A step on the job table other than a claim or a completion keeps the
invariant: an unfinished job stays unfinished or leaves a leak record, and a
leaked location stays on record. -/
theorem Followed.rows (fol : Followed s) (e : JobEvent) (notSubmit : isSubmit e = false)
    (notComplete : ∀ id claim result now, e ≠ .complete id claim result now) :
    Followed { s with jobs := jobApply .strict tm s.jobs e,
                      leaks := recordLeaks s.leaks (jobLeaks tm.job s.jobs.jobs e) } := by
  intro l i marked
  rcases fol l i marked with ⟨x, hx, live, at_⟩ | ⟨x, hx, at_⟩ | empty | changed
  · rcases job_fate (tm := tm) e notSubmit hx live with
      ⟨x', hx', live', same⟩ | done | ⟨y, hy, there⟩
    · exact .inl ⟨x', hx', live', by rw [same]; exact at_⟩
    · obtain ⟨claim, result, now, is⟩ := done
      exact absurd is (notComplete _ _ _ _)
    · exact .inr (.inl ⟨y, hy, there.trans at_⟩)
  · obtain ⟨y, hy, there⟩ := recordLeaks_keeps (new := jobLeaks tm.job s.jobs.jobs e) hx
    exact .inr (.inl ⟨y, hy, there.trans at_⟩)
  · exact .inr (.inr (.inl empty))
  · exact .inr (.inr (.inr changed))

/-- **Every step keeps every location marked for deletion accounted
for.** -/
theorem Followed.step {t : State} (ex : Exact s) (fol : Followed s) (step : Step w tm s t) :
    Followed t := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | ticketBegin id key placement size now =>
    exact fol.still rfl rfl rfl rfl rfl fun _ d =>
      dirtyOn_kept (fun t ht _ => List.mem_append_left _ ht) d
  | upload id etag =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, found]
      exact fol
    | some t0 =>
      simp only [allowed, found] at ok
      simp only [apply, found]
      obtain ⟨ht0, rfl⟩ := findTicket_some found
      intro l i marked
      rcases fol l i marked with job | leak | ⟨empty, zero⟩ | changed
      · exact .inl job
      · exact .inr (.inl leak)
      · by_cases here : l = ⟨t0.placement, t0.key⟩
        · -- The upload is under a ticket on this key, which now may have
          -- changed it.
          refine .inr (.inr (.inr ?_))
          have row : Ticket.touch t0.id Ticket.putRow t0 = { t0 with written := true } := by
            simp [Ticket.touch, Ticket.putRow, ok]
          have act : ({ t0 with written := true } : Ticket).active = true := ok
          simp only [dirtyOn, List.any_eq_true, List.mem_map, Bool.and_eq_true,
            decide_eq_true_eq]
          refine ⟨_, ⟨t0, ht0, rfl⟩, ?_, ?_⟩
          · rw [row, here]
          · rw [row]
            simp [Ticket.dirty, act]
        · exact .inr (.inr (.inl ⟨by simpa [Store.put, here] using empty, zero⟩))
      · exact .inr (.inr (.inr (dirtyOn_settle ((settles_put 0).touch t0.id) changed)))
  | ticketComplete id now =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, settleTicket, found]
      exact fol
    | some t0 =>
      simp only [allowed, found, Bool.and_eq_true] at ok
      simp only [apply, settleTicket, found]
      obtain ⟨ht0, rfl⟩ := findTicket_some found
      exact fol.settle ex ht0 ok.1
        ((settles_complete (Nat.le_refl s.inventory.begun) now).touch t0.id) rfl rfl rfl rfl rfl
        rfl
  | ticketRecover id now =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, settleTicket, found]
      exact fol
    | some t0 =>
      simp only [allowed, found, Bool.and_eq_true, decide_eq_true_eq] at ok
      simp only [apply, settleTicket, found]
      obtain ⟨ht0, rfl⟩ := findTicket_some found
      exact fol.settle ex ht0 ok.1
        ((settles_recover (Nat.le_refl s.inventory.begun) now).touch t0.id) rfl rfl rfl rfl rfl
        rfl
  | ticketAbort id now =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, found]
      exact fol
    | some t0 =>
      simp only [apply, found]
      exact fol.still rfl rfl rfl rfl rfl fun _ d =>
        dirtyOn_settle ((settles_abort 0 now).touch id) d
  | ticketPrune id now =>
    refine fol.still rfl rfl rfl rfl rfl fun _ d => dirtyOn_kept (fun t ht dirty => ?_) d
    have kept : t.prunable Policy.strict.pruneCoveredOnly tm.ticketRetention now = false := by
      cases prunable : t.prunable Policy.strict.pruneCoveredOnly tm.ticketRetention now with
      | false => rfl
      | true =>
        have free := Ticket.prunable_not_holds prunable
        rw [Ticket.dirty_holds dirty] at free
        cases free
    exact List.mem_filter.mpr ⟨ht, by simp [kept]⟩
  | inventoryPublish token now =>
    cases building : s.inventory.building with
    | none =>
      simp only [apply, building]
      exact fol
    | some b =>
      simp only [apply, building]
      -- A publication writes only `present` and `missing` rows.
      intro l i marked
      have row : publishPresence b.staged l = .deleting i := marked
      cases seen : b.staged l <;> simp [publishPresence, Pres.ofObserved, seen] at row
  | gcApply plan now =>
    cases found : findPlan s.plans plan with
    | none =>
      simp only [apply, found]
      exact fol
    | some p =>
      simp only [apply, found]
      intro l i marked
      have row : markDeleting s.presence (applyJobs .strict w s p now) l = .deleting i := marked
      cases made : (applyJobs .strict w s p now).find? fun j => decide (j.id.loc = l) with
      | some j =>
        have hj := List.mem_of_find?_eq_some made
        have at_ : j.id.loc = l := by simpa using List.find?_some made
        exact .inl ⟨j, List.mem_append_right _ hj, (apply_jobs_observed hj).2.1, at_⟩
      | none =>
        have same : markDeleting s.presence (applyJobs .strict w s p now) l = s.presence l := by
          simp [markDeleting, made]
        rcases fol l i (same.symm.trans row) with ⟨x, hx, rest⟩ | leak | empty | changed
        · exact .inl ⟨x, List.mem_append_left _ hx, rest⟩
        · exact .inr (.inl leak)
        · exact .inr (.inr (.inl empty))
        · exact .inr (.inr (.inr changed))
  | job e =>
    cases e with
    | submit id payload needs => simp [allowed, jobAllowed] at ok
    | claim id worker now =>
      cases found : s.jobs.find id with
      | none =>
        simp only [apply, found]
        exact fol
      | some j =>
        simp only [apply, found]
        intro l i marked
        rcases fol l i marked with ⟨x, hx, live, at_⟩ | leak | empty | changed
        · rcases job_fate (tm := tm) (.claim id worker now) rfl hx live with
            ⟨x', hx', live', same⟩ | ⟨_, _, _, is⟩ | ⟨y, hy, there⟩
          · exact .inl ⟨x', hx', live', by rw [same]; exact at_⟩
          · cases is
          · rw [jobLeaks_quiet (fun _ => rfl), recordLeaks_nil] at hy
            exact .inr (.inl ⟨y, hy, there.trans at_⟩)
        · exact .inr (.inl leak)
        · exact .inr (.inr (.inl empty))
        · exact .inr (.inr (.inr changed))
    | complete id claim result now =>
      intro l i marked
      have row : (if l = id.loc then Pres.missing else s.presence l) = .deleting i := marked
      by_cases here : l = id.loc
      · simp [here] at row
      · simp only [here, ite_false] at row
        rcases fol l i row with ⟨x, hx, live, at_⟩ | leak | ⟨empty, zero⟩ | changed
        · have other : x.id ≠ id := fun named => here (by rw [← at_, named])
          have same : Hub.Job.touch id (Hub.Job.completeRow claim result now) x = x := by
            simp [Hub.Job.touch, other]
          refine .inl ⟨x, ?_, live, at_⟩
          show x ∈ (jobApply .strict tm s.jobs (.complete id claim result now)).jobs
          rw [jobApply_strict]
          exact same ▸ List.mem_map_of_mem hx
        · exact .inr (.inl leak)
        · refine .inr (.inr (.inl ⟨empty, ?_⟩))
          have le := chargeAt_filter_le (fun c => !decide (c.loc = id.loc)) l s.ledger
          exact Nat.le_zero.mp (zero ▸ le)
        · exact .inr (.inr (.inr changed))
    | release id => exact fol.rows (.release id) rfl fun _ _ _ _ h => nomatch h
    | heartbeat id claim now =>
      exact fol.rows (.heartbeat id claim now) rfl fun _ _ _ _ h => nomatch h
    | fail id claim now => exact fol.rows (.fail id claim now) rfl fun _ _ _ _ h => nomatch h
    | lapse id now => exact fol.rows (.lapse id now) rfl fun _ _ _ _ h => nomatch h
    | cascade id now => exact fol.rows (.cascade id now) rfl fun _ _ _ _ h => nomatch h
    | abandon id now => exact fol.rows (.abandon id now) rfl fun _ _ _ _ h => nomatch h
    | prune id now => exact fol.rows (.prune id now) rfl fun _ _ _ _ h => nomatch h
    | crash worker => exact fol.rows (.crash worker) rfl fun _ _ _ _ h => nomatch h
  | land id attempt =>
    cases found : findReceipt s.receipts id attempt with
    | none =>
      simp only [apply, found]
      exact fol
    | some r =>
      simp only [apply, found]
      intro l i marked
      rcases fol l i marked with job | leak | ⟨empty, zero⟩ | changed
      · exact .inl job
      · exact .inr (.inl leak)
      · refine .inr (.inr (.inl ⟨?_, zero⟩))
        cases after : s.store.condDelete Policy.strict.exactIdentity id.loc r.expect l with
        | none => exact after
        | some found' =>
          rw [condDelete_shrinks after] at empty
          cases empty
      · exact .inr (.inr (.inr changed))
  | respond id claim answer =>
    simp only [apply]
    split <;> first | exact fol | exact fol.still rfl rfl rfl rfl rfl fun _ h => h
  | writeOff loc =>
    simp only [allowed, Bool.and_eq_true, Bool.not_eq_true', Option.isNone_iff_eq_none] at ok
    intro l i marked
    have lower := chargeAt_filter_le (fun c => !decide (c.loc = loc)) l s.ledger
    rcases fol l i marked with job | ⟨x, hx, at_⟩ | ⟨empty, zero⟩ | changed
    · exact .inl job
    · by_cases here : l = loc
      · -- The operator found the location empty; its charge is returned.
        refine .inr (.inr (.inl ⟨here ▸ ok.1.2, ?_⟩))
        rw [here]
        exact chargeAt_discharge s.ledger loc
      · refine .inr (.inl ⟨x, List.mem_filter.mpr ⟨hx, ?_⟩, at_⟩)
        simp only [Bool.not_eq_true', decide_eq_false_iff_not]
        exact fun same => here (at_.symm.trans same)
    · exact .inr (.inr (.inl ⟨empty, Nat.le_zero.mp (zero ▸ lower)⟩))
    · exact .inr (.inr (.inr changed))
  | markComplete id marks errors =>
    simp only [apply]
    split <;> first | exact fol | exact fol.still rfl rfl rfl rfl rfl fun _ h => h
  | planCreate id candidates orphans now =>
    simp only [apply]
    split <;> first | exact fol | exact fol.still rfl rfl rfl rfl rfl fun _ h => h
  | inventoryBegin | inventoryHeartbeat | inventoryScan | inventoryFail | inventoryReap | root
  | markBegin | markFail | acknowledge | planPrune | claimPrune | reap | close
  | receiptPrune | hold | unhold =>
    exact fol.still rfl rfl rfl rfl rfl fun _ h => h

/-- **Every location marked for deletion is accounted for in every reachable
state.** -/
theorem Followed.reach (reach : Reachable w tm s) : Followed s := by
  have all : Inv w s ∧ QuotaInv w s ∧ Exact s ∧ Followed s :=
    Star.invariant (step := Step w tm)
      (inv := fun s => Inv w s ∧ QuotaInv w s ∧ Exact s ∧ Followed s)
      (fun _ _ inv step =>
        ⟨inv.1.step step, inv.2.1.step step, inv.2.2.1.step inv.1 inv.2.1 step,
          inv.2.2.2.step inv.2.2.1 step⟩)
      reach ⟨Inv.initial w, QuotaInv.initial w, Exact.initial, Followed.initial⟩
  exact all.2.2.2

/-! ## Statements -/

/-- **Collection deletes on every placement, or leaves a recorded leak.** In
every reachable state, a location whose presence row is `deleting`, which is
every location an apply created a job for and that no job has cleared and no
inventory has looked at since, has an unfinished deletion job, or an open
leak record, or holds nothing and is charged nothing, or is under a ticket
that may have written its key. -/
theorem deleting_followed (reach : Reachable w tm s) {l : Loc} {i : Identity}
    (marked : s.presence l = .deleting i) :
    (∃ j ∈ s.jobs.jobs, j.phase.terminal = false ∧ j.id.loc = l) ∨
      (∃ x ∈ s.leaks, x.job.loc = l) ∨
      (s.store l = none ∧ chargeAt s.ledger l = 0) ∨
      dirtyOn s.tickets l.key = true :=
  Followed.reach reach l i marked

/-- **An apply marks every location it creates a job for**, on whatever
placement, with the identity the job is to remove. -/
theorem apply_marks_deleting {plan now : Nat} {p : Plan}
    (found : findPlan s.plans plan = some p) {j : DelJob}
    (created : j ∈ applyJobs .strict w s p now) :
    (apply .strict w tm s (.gcApply plan now)).presence j.id.loc = .deleting j.payload := by
  simp only [apply, found]
  exact markDeleting_row (fun x hx => (apply_jobs_observed hx).2.2) created

/-- **A deletion that was given up is on record.** In every reachable state,
a location marked for deletion that still holds an object, with no
unfinished job for it and no upload on its key, has an open leak record. -/
theorem given_up_leaves_leak (reach : Reachable w tm s) {l : Loc} {i found : Identity}
    (marked : s.presence l = .deleting i) (stored : s.store l = some found)
    (noJob : ∀ j ∈ s.jobs.jobs, j.phase.terminal = false → j.id.loc ≠ l)
    (clean : dirtyOn s.tickets l.key = false) : ∃ x ∈ s.leaks, x.job.loc = l := by
  rcases deleting_followed reach marked with ⟨j, hj, live, at_⟩ | leak | ⟨empty, _⟩ | changed
  · exact absurd at_ (noJob j hj live)
  · exact leak
  · rw [stored] at empty
    cases empty
  · rw [clean] at changed
    cases changed

end Hub.Cache
