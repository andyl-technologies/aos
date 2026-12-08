import Hub.Cache.Quota
import Hub.Cache.Orphan

/-!
# Exact leak accounting

`Hub.Cache.charge_exact` says a settled location that holds an object is
charged the object's size, and an empty one is charged nothing unless it has
an unfinished deletion job or a leak record. This module says how much such
an empty location is charged, and with that writes the committed counter as
a sum that does not mention the ledger except at a location with an upload
in progress.

## One open leak record per location

A leak record is the durable statement that a deletion was given up at a
location and how many bytes the location is still charged for it. The step
that makes a job dead writes the record with `Hub.Cache.recordLeaks`, which
replaces the open record of the same location, so a location never has two
(`leak_unique`). A sum over the open records therefore counts no location
twice.

In the specified protocol the replacement never has anything to replace: a
location with an open leak record has no unfinished job (`Residual.apart`),
because a job is created only at a location the last inventory recorded as
present and that no upload holds, and a publication keeps a leak record only
while an upload may have changed its key. The rule is stated as a
replacement all the same, so that an implementation that keeps the unique
key `(cache, placement, key)` on its leak table is correct by construction.

## What an empty location is charged

In every reachable state, for a location that holds nothing
(`residual_exact`):

* if it has an open leak record, it is charged exactly the record's bytes;
* if it has an unfinished deletion job, it is charged exactly the size of
  the object the job was created to remove, the one the inventory reviewed;
* otherwise it is charged nothing.

The first two never both apply. The reason is that a deletion job is created
at a location charged exactly its payload's size, nothing changes that
charge while the job is unfinished (an upload ticket cannot begin on the
key), the job's death copies the size into the leak record, and afterwards
the charge changes only when an upload under a ticket replaces the object,
in which case the location is not empty and no delete request in flight
names the new object.

## The equation

`quota_exact`: over any duplicate-free list of locations that includes
every charged one, the committed counter is

```text
used =   the sizes of the objects stored at locations with no upload in progress
       + the bytes of the open leak records of empty locations
       + the reviewed sizes of the unfinished deletion jobs of empty locations
       + what the locations with an upload in progress were charged before it
```

and the reservation counter is the sum of the active tickets' declared
sizes. The last term is the one place the ledger appears: while bytes
written under an active ticket are not yet confirmed, the location keeps the
charge of whatever the upload replaced, and the new bytes are covered by the
ticket's reservation. When the ticket completes the charge becomes the new
object's size and the term vanishes.

## What an implementer must do

* Keep a unique key on the leak table: one open record per placement and
  key, written by upsert in the transaction that records the job dead.
* Copy the job's reviewed size into the record; never recompute it from the
  placement.
* Nothing else: every other fact here is a consequence of the rules of
  `Hub.Cache.Protocol`.

## Theorems

* `keeps_touch`, `keeps_death`, `shrink_map`, `death_settled`: a step that
  can make a job dead keeps identity and payload, revives nothing, and
  leaves a finished row alone.
* `jobId_eq`: a job identity is its location and its epoch.
* `sum_map_add`: a sum of sums is the sum of the parts.
* `Residual.initial`, `Residual.next`, `Residual.still`, `Residual.settle`,
  `Residual.receipts`, `Residual.quiet`, `Residual.deaths`, `Residual.step`,
  `Residual.reach`: the invariant holds in every reachable state.
* `leak_unique`: **a location has at most one open leak record.**
* `leak_excludes_job`: a location with an open leak record has no unfinished
  deletion job.
* `residual_exact`: **an empty location is charged exactly its open leak
  record's bytes, or its unfinished job's reviewed size, or nothing.**
* `charge_split`: one location's charge as the four terms.
* `quota_exact`: **the committed counter is stored bytes, open leak
  records, deletions in progress, and the charges uploads in progress
  carry.**
-/

namespace Hub.Cache

variable [Placements]

open Hub.Job (Phase)

variable {w : World} {tm : Timing} {s : State}

/-! ## Row facts -/

/-- A transition restricted to the rows with one identity keeps identity and
payload and revives nothing, if the transition does. -/
theorem keeps_touch {f : DelJob → DelJob} (keeps : Keeps f) (id : JobId) :
    Keeps (Hub.Job.touch id f) := by
  intro j
  unfold Hub.Job.touch
  split
  · exact keeps j
  · exact ⟨rfl, rfl, fun h => h⟩

/-- A step that can make a job dead keeps every row's identity and payload
and revives nothing. -/
theorem keeps_death (jtm : Hub.Job.Timing) (jobs : List DelJob) (e : JobEvent) :
    Keeps (deathRow jtm jobs e) := by
  cases e with
  | fail id claim now => exact keeps_touch (keeps_fail jtm claim now) id
  | lapse id now => exact keeps_touch (keeps_lapse jtm now) id
  | cascade id now => exact keeps_touch (keeps_cascade jobs now) id
  | abandon id now => exact keeps_touch (keeps_abandon now) id
  | submit | release | claim | heartbeat | complete | prune | crash =>
    exact fun j => ⟨rfl, rfl, fun h => h⟩

/-- Rewriting every row with such a transition shrinks the table. -/
theorem shrink_map {f : DelJob → DelJob} (keeps : Keeps f) (jobs : List DelJob) :
    Shrink jobs (jobs.map f) := by
  intro j' hj'
  obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hj'
  obtain ⟨a, b, c⟩ := keeps j
  exact ⟨j, hj, a.symm, b.symm, c⟩

/-- A step that can make a job dead leaves a finished row alone. -/
theorem death_settled (jtm : Hub.Job.Timing) (jobs : List DelJob) (e : JobEvent) {j : DelJob}
    (done : j.phase.terminal = true) : deathRow jtm jobs e j = j := by
  cases e with
  | fail id claim now =>
    exact (Hub.Job.touch_lawful (Hub.Job.failRow_lawful (tm := jtm) jobs claim now) id).settled j done
  | lapse id now =>
    exact (Hub.Job.touch_lawful (Hub.Job.lapseRow_lawful (tm := jtm) jobs now) id).settled j done
  | cascade id now =>
    exact (Hub.Job.touch_lawful (Hub.Job.cascadeRow_lawful (tm := jtm) jobs now) id).settled j done
  | abandon id now =>
    exact (Hub.Job.touch_lawful (Hub.Job.abandonRow_lawful (tm := jtm) jobs now) id).settled j done
  | submit | release | claim | heartbeat | complete | prune | crash => rfl

/-- A job identity is its location and its epoch. -/
theorem jobId_eq {a b : JobId} (loc : a.loc = b.loc) (epoch : a.epoch = b.epoch) : a = b := by
  cases a
  cases b
  simp_all

omit [Placements] in
/-- A sum of sums is the sum of the parts. -/
theorem sum_map_add {α : Type} (f g : α → Nat) :
    ∀ l : List α, (l.map fun x => f x + g x).sum = (l.map f).sum + (l.map g).sum
  | [] => rfl
  | x :: rest => by
    have ih := sum_map_add f g rest
    simp only [List.map_cons, List.sum_cons, ih]
    omega

/-! ## The invariant -/

/-- A leak record's location is not recorded as holding an object, or an
upload may have changed its key since. Either way no deletion job can be
created there. -/
def Shadowed (s : State) (x : Leak) : Prop :=
  (∀ i, s.presence x.job.loc ≠ .present i) ∨ dirtyOn s.tickets x.job.loc.key = true

/-- A leak record's location is charged the record's bytes, or it holds an
object that no delete request in flight names: one an upload wrote after the
deletion was given up. -/
def Backed (s : State) (x : Leak) : Prop :=
  chargeAt s.ledger x.job.loc = x.bytes ∨
    ∃ i, s.store x.job.loc = some i ∧
      ∀ r ∈ s.receipts, r.flying = true → r.job.loc = x.job.loc → r.expect ≠ i

/-- What makes the charge of an empty location exact. -/
structure Residual (s : State) : Prop where
  /-- A location has at most one unfinished deletion job. -/
  single : ∀ a ∈ s.jobs.jobs, ∀ b ∈ s.jobs.jobs, a.phase.terminal = false →
    b.phase.terminal = false → a.id.loc = b.id.loc → a.id = b.id
  /-- An unfinished job's location is charged the size of the job's
  payload. -/
  job : ∀ j ∈ s.jobs.jobs, j.phase.terminal = false →
    chargeAt s.ledger j.id.loc = j.payload.size
  /-- A location has at most one open leak record. -/
  once : s.leaks.Pairwise fun x y => x.job.loc ≠ y.job.loc
  /-- A location with an open leak record has no unfinished job. -/
  apart : ∀ x ∈ s.leaks, ∀ j ∈ s.jobs.jobs, j.phase.terminal = false → j.id.loc ≠ x.job.loc
  /-- No job can be created at a leak record's location. -/
  shadowed : ∀ x ∈ s.leaks, Shadowed s x
  /-- A leak record's location is charged the record's bytes unless an
  upload has replaced the object. -/
  backed : ∀ x ∈ s.leaks, Backed s x

/-- An empty cache has no job and no leak record. -/
theorem Residual.initial : Residual State.initial :=
  { single := fun _ h => nomatch h
    job := fun _ h => nomatch h
    once := .nil
    apart := fun _ h => nomatch h
    shadowed := fun _ h => nomatch h
    backed := fun _ h => nomatch h }

/-- The invariant survives a step that creates no job and writes no leak
record, if the charge of an unfinished job's location is unchanged while the
job stays unfinished, and each surviving leak record keeps its two facts. -/
theorem Residual.next (res : Residual s) {s' : State}
    (jobs : Shrink s.jobs.jobs s'.jobs.jobs)
    (ledger : ∀ j ∈ s.jobs.jobs, j.phase.terminal = false →
      (∃ j' ∈ s'.jobs.jobs, j'.id = j.id ∧ j'.phase.terminal = false) →
      chargeAt s'.ledger j.id.loc = chargeAt s.ledger j.id.loc)
    (leaks : s'.leaks.Sublist s.leaks)
    (shadowed : ∀ x ∈ s'.leaks, Shadowed s x → Shadowed s' x)
    (backed : ∀ x ∈ s'.leaks, Backed s x → Backed s' x) : Residual s' := by
  refine ⟨fun a' ha' b' hb' liveA liveB same => ?_, fun j' hj' live => ?_,
    res.once.sublist leaks, fun x hx j' hj' live => ?_,
    fun x hx => shadowed x hx (res.shadowed x (leaks.subset hx)),
    fun x hx => backed x hx (res.backed x (leaks.subset hx))⟩
  · obtain ⟨a, ha, idA, _, wasA⟩ := jobs a' ha'
    obtain ⟨b, hb, idB, _, wasB⟩ := jobs b' hb'
    rw [← idA, ← idB]
    exact res.single a ha b hb (wasA liveA) (wasB liveB) (by rw [idA, idB]; exact same)
  · obtain ⟨j, hj, idJ, payload, was⟩ := jobs j' hj'
    rw [← idJ, ← payload, ledger j hj (was live) ⟨j', hj', idJ.symm, live⟩]
    exact res.job j hj (was live)
  · obtain ⟨j, hj, idJ, _, was⟩ := jobs j' hj'
    rw [← idJ]
    exact res.apart x (leaks.subset hx) j hj (was live)

/-- A step that changes none of the jobs, the ledger, the leak records, the
presence rows, the store, or the receipts, and leaves every key some ticket
may have changed still so, keeps the invariant. -/
theorem Residual.still (res : Residual s) {s' : State} (jobs : s'.jobs = s.jobs)
    (ledger : s'.ledger = s.ledger) (leaks : s'.leaks = s.leaks)
    (presence : s'.presence = s.presence) (store : s'.store = s.store)
    (receipts : s'.receipts = s.receipts)
    (dirty : ∀ k, dirtyOn s.tickets k = true → dirtyOn s'.tickets k = true) : Residual s' := by
  refine res.next (by rw [jobs]; exact Shrink.refl _) (fun _ _ _ _ => by rw [ledger])
    (by rw [leaks]; exact List.Sublist.refl _) (fun x _ sh => ?_) (fun x _ ow => ?_)
  · rcases sh with unseen | changed
    · exact .inl (by rw [presence]; exact unseen)
    · exact .inr (dirty _ changed)
  · unfold Backed
    rw [ledger, store, receipts]
    exact ow

/-- Settling an active ticket keeps the invariant: no unfinished job targets
its key, and if bytes were written under it the location holds them and no
request in flight can reach them. -/
theorem Residual.settle (inv : Inv w s) (ex : Exact s) (res : Residual s) {t0 : Ticket}
    (ht0 : t0 ∈ s.tickets) (act : t0.active = true) {s' : State} {f : Ticket → Ticket}
    {attempt : Nat} (settles : Settles attempt f) (tickets : s'.tickets = s.tickets.map f)
    (store : s'.store = s.store)
    (ledger : s'.ledger =
      if t0.written then recharge s.ledger ⟨t0.placement, t0.key⟩ t0.size else s.ledger)
    (jobs : s'.jobs = s.jobs) (leaks : s'.leaks = s.leaks) (receipts : s'.receipts = s.receipts)
    (presence : s'.presence = s.presence) : Residual s' := by
  have holds : t0.holds = true := by simp [Ticket.holds, act]
  have other : ∀ l : Loc, (⟨t0.placement, t0.key⟩ : Loc) ≠ l →
      chargeAt s'.ledger l = chargeAt s.ledger l := by
    intro l apart
    rw [ledger]
    split
    · exact chargeAt_recharge_ne s.ledger t0.size apart
    · rfl
  refine res.next (by rw [jobs]; exact Shrink.refl _) (fun j hj live _ => ?_)
    (by rw [leaks]; exact List.Sublist.refl _) (fun x _ sh => ?_) (fun x _ ow => ?_)
  · refine other _ fun here => ?_
    exact inv.fence t0 ht0 holds t0.key (Ticket.guards_self w t0)
      (.inl ⟨j, hj, live, by rw [← here]⟩)
  · rcases sh with unseen | changed
    · exact .inl (by rw [presence]; exact unseen)
    · exact .inr (by rw [tickets]; exact dirtyOn_settle settles changed)
  · by_cases here : (⟨t0.placement, t0.key⟩ : Loc) = x.job.loc
    · cases wr : t0.written with
      | false =>
        unfold Backed at ow ⊢
        rw [ledger, store, receipts]
        simpa [wr] using ow
      | true =>
        obtain ⟨i, stored, _⟩ := ex.sized t0 ht0 act wr
        refine .inr ⟨i, by rw [store, ← here]; exact stored, fun r hr flying at_ => ?_⟩
        rw [receipts] at hr
        refine absurd ?_ (inv.fence t0 ht0 holds t0.key (Ticket.guards_self w t0))
        exact .inr ⟨r, hr, flying, by rw [at_, ← here]⟩
    · unfold Backed
      rw [other _ here, store, receipts]
      exact ow

/-- A step that only rewrites receipts keeps the invariant, if every request
in flight afterwards was in flight before, for the same job and naming the
same object. -/
theorem Residual.receipts (res : Residual s) {s' : State} (jobs : s'.jobs = s.jobs)
    (ledger : s'.ledger = s.ledger) (leaks : s'.leaks = s.leaks)
    (presence : s'.presence = s.presence) (store : s'.store = s.store)
    (tickets : s'.tickets = s.tickets)
    (older : ∀ r' ∈ s'.receipts, r'.flying = true →
      ∃ r ∈ s.receipts, r.flying = true ∧ r.job = r'.job ∧ r.expect = r'.expect) :
    Residual s' := by
  refine res.next (by rw [jobs]; exact Shrink.refl _) (fun _ _ _ _ => by rw [ledger])
    (by rw [leaks]; exact List.Sublist.refl _) (fun x _ sh => ?_) (fun x _ ow => ?_)
  · unfold Shadowed
    rw [presence, tickets]
    exact sh
  · rcases ow with exact | ⟨i, stored, far⟩
    · exact .inl (by rw [ledger]; exact exact)
    · refine .inr ⟨i, by rw [store]; exact stored, fun r' hr' flying at_ => ?_⟩
      obtain ⟨r, hr, wasFlying, job, expect⟩ := older r' hr' flying
      rw [← expect]
      exact far r hr wasFlying (by rw [job]; exact at_)

/-- A step on the job table that can make no job dead keeps the
invariant. -/
theorem Residual.quiet (res : Residual s) (e : JobEvent) (notSubmit : isSubmit e = false)
    (quiet : ∀ j, deathRow tm.job s.jobs.jobs e j = j) :
    Residual { s with jobs := jobApply .strict tm s.jobs e,
                      leaks := recordLeaks s.leaks (jobLeaks tm.job s.jobs.jobs e) } := by
  refine res.next ?_ (fun _ _ _ _ => rfl) ?_ (fun _ _ h => h) (fun _ _ h => h)
  · show Shrink s.jobs.jobs (jobApply .strict tm s.jobs e).jobs
    rw [jobApply_strict]
    exact shrink_apply tm.job s.jobs notSubmit
  · show (recordLeaks s.leaks (jobLeaks tm.job s.jobs.jobs e)).Sublist s.leaks
    rw [jobLeaks_quiet quiet, recordLeaks_nil]
    exact List.Sublist.refl _

/-- **A step that records jobs dead keeps the invariant.** Each new leak
record replaces the open record of its location; its bytes are the size the
job's location was charged; and no other unfinished job targets that
location. -/
theorem Residual.deaths (inv : Inv w s) (unique : s.jobs.jobs.Pairwise fun a b => a.id ≠ b.id)
    (res : Residual s) (e : JobEvent)
    (rows : (jobApply .strict tm s.jobs e).jobs =
      s.jobs.jobs.map (deathRow tm.job s.jobs.jobs e)) :
    Residual { s with jobs := jobApply .strict tm s.jobs e,
                      leaks := recordLeaks s.leaks (jobLeaks tm.job s.jobs.jobs e) } := by
  have keeps := keeps_death tm.job s.jobs.jobs e
  have shrink : Shrink s.jobs.jobs (jobApply .strict tm s.jobs e).jobs := by
    rw [rows]
    exact shrink_map keeps _
  -- What a row that leaves a leak record was.
  have row : ∀ {j : DelJob} {x : Leak}, leakRow tm.job s.jobs.jobs e j = some x →
      j.phase.terminal = false ∧ x.job = j.id ∧ x.bytes = j.payload.size ∧
        (deathRow tm.job s.jobs.jobs e j).phase.terminal = true := by
    intro j x made
    obtain ⟨alive, job, bytes, dead⟩ := leakRow_some made
    refine ⟨?_, job, bytes, by rw [dead]; rfl⟩
    cases done : j.phase.terminal with
    | false => rfl
    | true =>
      rw [death_settled tm.job s.jobs.jobs e done] at dead
      rw [dead] at alive
      cases alive
  have fresh : ∀ x ∈ jobLeaks tm.job s.jobs.jobs e, ∃ j ∈ s.jobs.jobs,
      j.phase.terminal = false ∧ x.job = j.id ∧ x.bytes = j.payload.size ∧
        (deathRow tm.job s.jobs.jobs e j).phase.terminal = true := by
    intro x hx
    obtain ⟨j, hj, made⟩ := List.mem_filterMap.mp hx
    exact ⟨j, hj, row made⟩
  refine ⟨fun a' ha' b' hb' liveA liveB same => ?_, fun j' hj' live => ?_, ?_,
    fun x hx j' hj' live at_ => ?_, fun x hx => ?_, fun x hx => ?_⟩
  · obtain ⟨a, ha, idA, _, wasA⟩ := shrink a' ha'
    obtain ⟨b, hb, idB, _, wasB⟩ := shrink b' hb'
    rw [← idA, ← idB]
    exact res.single a ha b hb (wasA liveA) (wasB liveB) (by rw [idA, idB]; exact same)
  · obtain ⟨j, hj, idJ, payload, was⟩ := shrink j' hj'
    rw [← idJ, ← payload]
    exact res.job j hj (was live)
  · show (recordLeaks s.leaks (jobLeaks tm.job s.jobs.jobs e)).Pairwise _
    refine List.pairwise_append.mpr ⟨res.once.sublist List.filter_sublist, ?_, fun a ha b hb => ?_⟩
    · have base : s.jobs.jobs.Pairwise fun a b =>
          a ∈ s.jobs.jobs ∧ b ∈ s.jobs.jobs ∧ a.id ≠ b.id :=
        unique.imp_of_mem fun ha hb apart => ⟨ha, hb, apart⟩
      refine base.filterMap _ fun a b ⟨ha, hb, apart⟩ x hx y hy same => ?_
      obtain ⟨liveA, jobA, _, _⟩ := row hx
      obtain ⟨liveB, jobB, _, _⟩ := row hy
      rw [jobA, jobB] at same
      exact apart (res.single a ha b hb liveA liveB same)
    · have unreplaced := (List.mem_filter.mp ha).2
      simp only [leakedAt, Bool.not_eq_true', List.any_eq_false, decide_eq_true_eq] at unreplaced
      exact fun same => unreplaced b hb same.symm
  · have created : j' ∈ (jobApply .strict tm s.jobs e).jobs := hj'
    rw [rows] at created
    obtain ⟨j0, hj0, rfl⟩ := List.mem_map.mp created
    have was : j0.phase.terminal = false := (keeps j0).2.2 live
    rw [(keeps j0).1] at at_
    rcases mem_recordLeaks hx with ⟨old, _⟩ | new
    · exact res.apart x old j0 hj0 was at_
    · obtain ⟨j, hj, liveJ, job, _, dead⟩ := fresh x new
      rw [job] at at_
      have isJ : j0 = j :=
        Hub.Job.unique_row unique hj0 hj (res.single j0 hj0 j hj was liveJ at_)
      rw [isJ, dead] at live
      cases live
  · rcases mem_recordLeaks hx with ⟨old, _⟩ | new
    · exact res.shadowed x old
    · obtain ⟨j, hj, liveJ, job, _, _⟩ := fresh x new
      refine .inl fun i seen => ?_
      have recorded : s.presence j.id.loc = .present i := by rw [← job]; exact seen
      rcases inv.job_presence j hj liveJ with deleting | missing
      · rw [deleting] at recorded
        cases recorded
      · rw [missing] at recorded
        cases recorded
  · rcases mem_recordLeaks hx with ⟨old, _⟩ | new
    · exact res.backed x old
    · obtain ⟨j, hj, liveJ, job, bytes, _⟩ := fresh x new
      refine .inl ?_
      show chargeAt s.ledger x.job.loc = x.bytes
      rw [job, bytes]
      exact res.job j hj liveJ

/-- **Every step keeps the charge of an empty location exact.** -/
theorem Residual.step {t : State} (inv : Inv w s) (sched : Sched w tm s) (ex : Exact s)
    (res : Residual s) (step : Step w tm s t) : Residual t := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | ticketBegin id key placement size now =>
    exact res.still rfl rfl rfl rfl rfl rfl fun _ d =>
      dirtyOn_kept (fun t ht _ => List.mem_append_left _ ht) d
  | upload id etag =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, found]
      exact res
    | some t0 =>
      simp only [allowed, found] at ok
      simp only [apply, found]
      obtain ⟨ht0, rfl⟩ := findTicket_some found
      refine res.next (Shrink.refl _) (fun _ _ _ _ => rfl) (List.Sublist.refl _)
        (fun x _ sh => ?_) (fun x _ ow => ?_)
      · rcases sh with unseen | changed
        · exact .inl unseen
        · exact .inr (dirtyOn_settle ((settles_put 0).touch t0.id) changed)
      · by_cases here : x.job.loc = ⟨t0.placement, t0.key⟩
        · refine .inr ⟨⟨etag, t0.size, s.nextUpload⟩, by simp [Store.put, here],
            fun r hr flying at_ => ?_⟩
          refine absurd ?_ (inv.fence t0 ht0 (by simp [Ticket.holds, ok]) t0.key
            (Ticket.guards_self w t0))
          exact .inr ⟨r, hr, flying, by rw [at_, here]⟩
        · rcases ow with exact | ⟨i, stored, far⟩
          · exact .inl exact
          · exact .inr ⟨i, by simpa [Store.put, here] using stored, far⟩
  | ticketComplete id now =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, settleTicket, found]
      exact res
    | some t0 =>
      simp only [allowed, found, Bool.and_eq_true] at ok
      simp only [apply, settleTicket, found]
      obtain ⟨ht0, rfl⟩ := findTicket_some found
      exact res.settle inv ex ht0 ok.1
        ((settles_complete (Nat.le_refl s.inventory.begun) now).touch t0.id) rfl rfl rfl rfl rfl
        rfl rfl
  | ticketRecover id now =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, settleTicket, found]
      exact res
    | some t0 =>
      simp only [allowed, found, Bool.and_eq_true, decide_eq_true_eq] at ok
      simp only [apply, settleTicket, found]
      obtain ⟨ht0, rfl⟩ := findTicket_some found
      exact res.settle inv ex ht0 ok.1
        ((settles_recover (Nat.le_refl s.inventory.begun) now).touch t0.id) rfl rfl rfl rfl rfl
        rfl rfl
  | ticketAbort id now =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, found]
      exact res
    | some t0 =>
      simp only [apply, found]
      exact res.still rfl rfl rfl rfl rfl rfl fun _ d =>
        dirtyOn_settle ((settles_abort 0 now).touch id) d
  | ticketPrune id now =>
    refine res.still rfl rfl rfl rfl rfl rfl fun _ d => dirtyOn_kept (fun t ht dirty => ?_) d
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
      exact res
    | some b =>
      simp only [allowed, building, Bool.and_eq_true, Bool.not_eq_true'] at ok
      simp only [apply, building]
      refine res.next (Shrink.refl _) (fun j hj live _ => ?_) List.filter_sublist
        (fun x hx _ => .inr (List.mem_filter.mp hx).2) (fun x hx ow => ?_)
      · rw [all_terminal ok.1.2 j hj] at live
        cases live
      · -- A record that is kept is not one the publication settles.
        have dirty := (List.mem_filter.mp hx).2
        have unsettled : x.job.loc ∉ settledEmpty b.staged
            (publishTickets b.attempt (s.inventory.generation + 1) s.tickets) s.leaks := by
          intro settled
          simp only [settledEmpty, List.mem_map, List.mem_filter, Bool.and_eq_true,
            Bool.not_eq_true'] at settled
          obtain ⟨y, ⟨_, clean, _⟩, same⟩ := settled
          rw [same, dirty] at clean
          cases clean
        have same : chargeAt (dischargeAll s.ledger (settledEmpty b.staged
            (publishTickets b.attempt (s.inventory.generation + 1) s.tickets) s.leaks))
            x.job.loc = chargeAt s.ledger x.job.loc :=
          chargeAt_filter_keep _ _ s.ledger fun c _ here => by simp [here, unsettled]
        unfold Backed
        rw [same]
        exact ow
  | gcApply plan now =>
    cases found : findPlan s.plans plan with
    | none =>
      simp only [apply, found]
      exact res
    | some p =>
      simp only [apply, found]
      have seen : ∀ j ∈ applyJobs .strict w s p now,
          j.id.epoch = s.epoch ∧ j.phase.terminal = false ∧
            s.presence j.id.loc = .present j.payload := fun j hj => apply_jobs_observed hj
      have free : ∀ j ∈ applyJobs .strict w s p now, ∀ t ∈ s.tickets, t.holds = true →
          t.key ≠ j.id.loc.key := by
        intro j hj t ht holds key
        have unheld := apply_spares_held_keys hj
        simp only [holdsOn, List.any_eq_false, Bool.and_eq_true, not_and,
          Bool.not_eq_true] at unheld
        have guards := unheld t ht holds
        rw [← key, Ticket.guards_self] at guards
        cases guards
      have clash : ∀ a ∈ s.jobs.jobs, a.phase.terminal = false →
          ∀ b ∈ applyJobs .strict w s p now, a.id.loc ≠ b.id.loc := by
        intro a ha live b hb same
        have recorded := (seen b hb).2.2
        rw [← same] at recorded
        rcases inv.job_presence a ha live with deleting | missing
        · rw [deleting] at recorded
          cases recorded
        · rw [missing] at recorded
          cases recorded
      refine ⟨fun a ha b hb liveA liveB same => ?_, fun j hj live => ?_, res.once,
        fun x hx j hj live at_ => ?_, fun x hx => ?_, fun x hx => res.backed x hx⟩
      · rcases List.mem_append.mp ha with oldA | newA <;>
          rcases List.mem_append.mp hb with oldB | newB
        · exact res.single a oldA b oldB liveA liveB same
        · exact absurd same (clash a oldA liveA b newB)
        · exact absurd same.symm (clash b oldB liveB a newA)
        · exact jobId_eq same ((seen a newA).1.trans (seen b newB).1.symm)
      · rcases List.mem_append.mp hj with old | new
        · exact res.job j old live
        · -- The inventory saw the payload, no upload has touched the key since,
          -- and the location is charged what is stored there.
          have clean : dirtyOn s.tickets j.id.loc.key = false :=
            clean_of_not_held (free j new)
          have agrees := inv.presence_exact j.id.loc clean
          rw [(seen j new).2.2] at agrees
          refine ex.charged j.id.loc j.payload agrees fun ⟨t, ht, act, _, at_⟩ => ?_
          exact free j new t ht (by simp [Ticket.holds, act]) (by rw [← at_])
      · rcases List.mem_append.mp hj with old | new
        · exact res.apart x hx j old live at_
        · rcases res.shadowed x hx with unseen | changed
          · exact unseen j.payload (by rw [← at_]; exact (seen j new).2.2)
          · obtain ⟨t, ht, holds, key⟩ := Ticket.dirty_guard changed
            exact free j new t ht holds (by rw [key, at_])
      · rcases res.shadowed x hx with unseen | changed
        · refine .inl fun i recorded => ?_
          rcases markDeleting_cases (fun j hj => (seen j hj).2.2) x.job.loc with same | ⟨_, _, now_⟩
          · exact unseen i (same.symm.trans recorded)
          · exact nomatch now_.symm.trans recorded
        · exact .inr changed
  | job e =>
    cases e with
    | submit id payload needs => simp [allowed, jobAllowed] at ok
    | claim id worker now =>
      cases found : s.jobs.find id with
      | none =>
        simp only [apply, found]
        exact res
      | some j =>
        simp only [allowed, jobAllowed, found, Bool.and_eq_true] at ok
        simp only [apply, found]
        obtain ⟨hj, rfl⟩ := findJob_some found
        refine res.next ?_ (fun _ _ _ _ => rfl) (List.Sublist.refl _) (fun _ _ h => h)
          (fun x hx ow => ?_)
        · show Shrink s.jobs.jobs (jobApply .strict tm s.jobs (.claim j.id worker now)).jobs
          rw [jobApply_strict]
          exact shrink_apply tm.job s.jobs rfl
        · rcases ow with exact | ⟨i, stored, far⟩
          · exact .inl exact
          · refine .inr ⟨i, stored, fun r hr flying at_ => ?_⟩
            rcases mem_openReceipt hr with old | named
            · exact far r old flying at_
            · rw [named] at at_
              exact absurd at_ (res.apart x hx j hj (claimable_live ok.1.1.1))
    | complete id claim result now =>
      simp only [allowed, jobAllowed, Bool.and_eq_true] at ok
      cases found : s.jobs.find id with
      | none => simp [found] at ok
      | some j =>
        obtain ⟨hj, rfl⟩ := findJob_some found
        have own : Hub.Job.owned claim j = true := by
          cases receipt : findReceipt s.receipts j.id j.attempt with
          | none => simp [found, receipt] at ok
          | some r =>
            simp only [found, receipt, Bool.and_eq_true] at ok
            exact ok.2.1.1
        have live : j.phase.terminal = false := by
          cases hp : j.phase <;> simp [Hub.Job.owned, hp, Phase.terminal] at own ⊢
        refine res.next ?_ (fun j0 hj0 live0 ⟨j', hj', idJ, liveJ⟩ => ?_) (List.Sublist.refl _)
          (fun x hx sh => ?_) (fun x hx ow => ?_)
        · show Shrink s.jobs.jobs (jobApply .strict tm s.jobs (.complete j.id claim result now)).jobs
          rw [jobApply_strict]
          exact shrink_apply tm.job s.jobs rfl
        · -- The completed job is the only unfinished one at its location.
          refine chargeAt_discharge_other s.ledger fun here => ?_
          have isJ : j0 = j :=
            Hub.Job.unique_row sched.table.ids_unique hj0 hj
              (res.single j0 hj0 j hj live0 live here.symm)
          subst isJ
          have hj'' : j' ∈ (jobApply .strict tm s.jobs (.complete j0.id claim result now)).jobs :=
            hj'
          rw [jobApply_strict] at hj''
          obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hj''
          have idY : y.id = j0.id := by
            rw [← idJ]
            exact ((keeps_touch (keeps_complete claim result now) j0.id) y).1.symm
          have isY : y = j0 := Hub.Job.unique_row sched.table.ids_unique hy hj0 idY
          subst isY
          simp [Hub.Job.touch, Hub.Job.completeRow, own, Phase.terminal] at liveJ
        · rcases sh with unseen | changed
          · refine .inl fun i recorded => ?_
            have row : (if x.job.loc = j.id.loc then Pres.missing else s.presence x.job.loc) =
                .present i := recorded
            split at row
            · cases row
            · exact unseen i row
          · exact .inr changed
        · have apart : j.id.loc ≠ x.job.loc := res.apart x hx j hj live
          rcases ow with exact | far
          · exact .inl ((chargeAt_discharge_other s.ledger apart).trans exact)
          · exact .inr far
    | release id => exact res.quiet (.release id) rfl fun _ => rfl
    | heartbeat id claim now => exact res.quiet (.heartbeat id claim now) rfl fun _ => rfl
    | prune id now => exact res.quiet (.prune id now) rfl fun _ => rfl
    | crash worker => exact res.quiet (.crash worker) rfl fun _ => rfl
    | fail id claim now =>
      exact res.deaths inv sched.table.ids_unique (.fail id claim now)
        (by rw [jobApply_strict]; rfl)
    | lapse id now =>
      exact res.deaths inv sched.table.ids_unique (.lapse id now) (by rw [jobApply_strict]; rfl)
    | cascade id now =>
      exact res.deaths inv sched.table.ids_unique (.cascade id now) (by rw [jobApply_strict]; rfl)
    | abandon id now =>
      exact res.deaths inv sched.table.ids_unique (.abandon id now) (by rw [jobApply_strict]; rfl)
  | land id attempt =>
    cases found : findReceipt s.receipts id attempt with
    | none =>
      simp only [apply, found]
      exact res
    | some r =>
      simp only [allowed, found] at ok
      simp only [apply, found]
      obtain ⟨hr, rfl, _⟩ := findReceipt_some found
      refine res.next (Shrink.refl _) (fun _ _ _ _ => rfl) (List.Sublist.refl _) (fun _ _ h => h)
        (fun x hx ow => ?_)
      rcases ow with exact | ⟨i, stored, far⟩
      · exact .inl exact
      · -- The request names another object, so the delete leaves this one.
        refine .inr ⟨i, ?_, far⟩
        show s.store.condDelete true r.job.loc r.expect x.job.loc = some i
        by_cases here : x.job.loc = r.job.loc
        · have other : i ≠ r.expect := fun same => far r hr ok here.symm same.symm
          rw [here] at stored ⊢
          rw [condDelete_exact, stored]
          simp [other]
        · rw [condDelete_other true s.store r.expect here]
          exact stored
  | respond id claim answer =>
    cases found : s.jobs.find id with
    | none =>
      simp only [apply, found]
      exact res
    | some j =>
      simp only [apply, found]
      refine res.receipts rfl rfl rfl rfl rfl rfl fun r' hr' flying => ?_
      obtain ⟨old, hold, job, _, expect, flight, _⟩ := respondReceipt_spec hr'
      exact ⟨old, hold, flight ▸ flying, job.symm, expect.symm⟩
  | close id attempt =>
    refine res.receipts rfl rfl rfl rfl rfl rfl fun r' hr' flying => ?_
    obtain ⟨old, hold, job, _, expect, _, flight⟩ := closeReceipt_spec hr'
    exact ⟨old, hold, flight flying, job.symm, expect.symm⟩
  | receiptPrune id attempt =>
    exact res.receipts rfl rfl rfl rfl rfl rfl fun r' hr' flying =>
      ⟨r', (List.mem_filter.mp hr').1, flying, rfl, rfl⟩
  | writeOff loc =>
    simp only [allowed, Bool.and_eq_true, Bool.not_eq_true', Option.isNone_iff_eq_none] at ok
    have idle : ∀ j ∈ s.jobs.jobs, j.phase.terminal = false → j.id.loc ≠ loc := by
      intro j hj live here
      have none_ := ok.1.1.2
      simp only [List.any_eq_false, Bool.and_eq_true, decide_eq_true_eq, not_and, DelJob.live,
        Bool.not_eq_true'] at none_
      exact none_ j hj live here
    refine res.next (Shrink.refl _) (fun j hj live _ => ?_) List.filter_sublist (fun _ _ h => h)
      (fun x hx ow => ?_)
    · exact chargeAt_discharge_other s.ledger fun here => idle j hj live here.symm
    · have apart : loc ≠ x.job.loc := by
        have kept := (List.mem_filter.mp hx).2
        simp only [Bool.not_eq_true', decide_eq_false_iff_not] at kept
        exact fun here => kept here.symm
      rcases ow with exact | far
      · exact .inl ((chargeAt_discharge_other s.ledger apart).trans exact)
      · exact .inr far
  | markComplete id marks errors =>
    simp only [apply]
    split <;> first | exact res | exact res.still rfl rfl rfl rfl rfl rfl fun _ h => h
  | planCreate id candidates orphans now =>
    simp only [apply]
    split <;> first | exact res | exact res.still rfl rfl rfl rfl rfl rfl fun _ h => h
  | inventoryBegin | inventoryHeartbeat | inventoryScan | inventoryFail | inventoryReap | root
  | markBegin | markFail | acknowledge | planPrune | claimPrune | reap | hold | unhold =>
    exact res.still rfl rfl rfl rfl rfl rfl fun _ h => h

/-- **The charge of an empty location is exact in every reachable state.** -/
theorem Residual.reach (valid : tm.job.Valid) (reach : Reachable w tm s) : Residual s := by
  have all : Inv w s ∧ Sched w tm s ∧ QuotaInv w s ∧ Exact s ∧ Residual s :=
    Star.invariant (step := Step w tm)
      (inv := fun s => Inv w s ∧ Sched w tm s ∧ QuotaInv w s ∧ Exact s ∧ Residual s)
      (fun _ _ inv step =>
        ⟨inv.1.step step, inv.2.1.step valid inv.1 step, inv.2.2.1.step step,
          inv.2.2.2.1.step inv.1 inv.2.2.1 step, inv.2.2.2.2.step inv.1 inv.2.1 inv.2.2.2.1 step⟩)
      reach ⟨Inv.initial w, Sched.initial w tm, QuotaInv.initial w, Exact.initial, Residual.initial⟩
  exact all.2.2.2.2

/-! ## What an empty location is charged -/

/-- **A location has at most one open leak record.** -/
theorem leak_unique (valid : tm.job.Valid) (reach : Reachable w tm s) :
    s.leaks.Pairwise fun x y => x.job.loc ≠ y.job.loc :=
  (Residual.reach valid reach).once

/-- **A location with an open leak record has no unfinished deletion job**,
so a second death never finds a record to replace. -/
theorem leak_excludes_job (valid : tm.job.Valid) (reach : Reachable w tm s) {x : Leak}
    (hx : x ∈ s.leaks) {j : DelJob} (hj : j ∈ s.jobs.jobs) (live : j.phase.terminal = false) :
    j.id.loc ≠ x.job.loc :=
  (Residual.reach valid reach).apart x hx j hj live

/-- **The charge of an empty location is exact.** In every reachable state,
a location that holds nothing is charged the bytes of its open leak record,
if it has one; the size of the object its unfinished deletion job was
created to remove, if it has one; and nothing otherwise. -/
theorem residual_exact (valid : tm.job.Valid) (reach : Reachable w tm s) {l : Loc}
    (empty : s.store l = none) :
    (∀ x ∈ s.leaks, x.job.loc = l → chargeAt s.ledger l = x.bytes) ∧
      (∀ j ∈ s.jobs.jobs, j.phase.terminal = false → j.id.loc = l →
        chargeAt s.ledger l = j.payload.size) ∧
      ((∀ x ∈ s.leaks, x.job.loc ≠ l) →
        (∀ j ∈ s.jobs.jobs, j.phase.terminal = false → j.id.loc ≠ l) →
        chargeAt s.ledger l = 0) := by
  have res := Residual.reach valid reach
  refine ⟨fun x hx here => ?_, fun j hj live here => ?_, fun noLeak noJob => ?_⟩
  · subst here
    rcases res.backed x hx with exact | ⟨i, stored, _⟩
    · exact exact
    · rw [empty] at stored
      cases stored
  · subst here
    exact res.job j hj live
  · have settled : ¬ Uploading s l := fun ⟨t, ht, act, wr, at_⟩ => by
      obtain ⟨i, stored, _⟩ := (Exact.reach reach).sized t ht act wr
      rw [at_, empty] at stored
      cases stored
    rcases (charge_exact reach settled).2 empty with zero | ⟨j, hj, live, here⟩ | ⟨x, hx, here⟩
    · exact zero
    · exact absurd here (noJob j hj live)
    · exact absurd here (noLeak x hx)

/-! ## The equation -/

/-- The open leak record of a location, if it has one. -/
def leakAt (leaks : List Leak) (l : Loc) : Option Leak :=
  leaks.find? fun x => decide (x.job.loc = l)

/-- The unfinished deletion job of a location, if it has one. -/
def liveAt (jobs : List DelJob) (l : Loc) : Option DelJob :=
  jobs.find? fun j => j.live && decide (j.id.loc = l)

/-- The size of the object stored at a location with no upload in
progress. -/
def storedDue (s : State) (uploading : Loc → Bool) (l : Loc) : Nat :=
  match s.store l with
  | some i => if uploading l then 0 else i.size
  | none => 0

/-- The bytes of the open leak record of an empty location. -/
def leakDue (s : State) (l : Loc) : Nat :=
  match s.store l, leakAt s.leaks l with
  | none, some x => x.bytes
  | _, _ => 0

/-- The reviewed size of the unfinished deletion job of an empty location
with no leak record: the delete has landed and its completion is not
recorded yet. -/
def pendingDue (s : State) (l : Loc) : Nat :=
  match s.store l, leakAt s.leaks l, liveAt s.jobs.jobs l with
  | none, none, some j => j.payload.size
  | _, _, _ => 0

/-- What a location with an upload in progress is charged: the charge it had
before the upload, kept until the ticket completes. -/
def carried (s : State) (uploading : Loc → Bool) (l : Loc) : Nat :=
  if uploading l then chargeAt s.ledger l else 0

/-- **One location's charge, term by term.** In every reachable state a
location is charged the size of the object stored there when no upload is in
progress; the bytes of its open leak record, or else the reviewed size of
its unfinished deletion job, when it holds nothing; and what it was charged
before, while an upload is in progress. -/
theorem charge_split (valid : tm.job.Valid) (reach : Reachable w tm s) {uploading : Loc → Bool}
    (decides : ∀ l, uploading l = true ↔ Uploading s l) (l : Loc) :
    chargeAt s.ledger l =
      storedDue s uploading l + leakDue s l + pendingDue s l + carried s uploading l := by
  cases stored : s.store l with
  | some i =>
    cases busy : uploading l with
    | true => simp [storedDue, leakDue, pendingDue, carried, stored, busy]
    | false =>
      have settled : ¬ Uploading s l := fun up => by
        rw [(decides l).mpr up] at busy
        cases busy
      simpa [storedDue, leakDue, pendingDue, carried, stored, busy] using
        (Exact.reach reach).charged l i stored settled
  | none =>
    have idle : uploading l = false := by
      cases busy : uploading l with
      | false => rfl
      | true =>
        obtain ⟨t, ht, act, wr, at_⟩ := (decides l).mp busy
        obtain ⟨i, here, _⟩ := (Exact.reach reach).sized t ht act wr
        rw [at_, stored] at here
        cases here
    obtain ⟨leaked, working, free⟩ := residual_exact valid reach stored
    cases leak : leakAt s.leaks l with
    | some x =>
      have hx := List.mem_of_find?_eq_some leak
      have here : x.job.loc = l := by simpa using List.find?_some leak
      simpa [storedDue, leakDue, pendingDue, carried, stored, idle, leak] using leaked x hx here
    | none =>
      have noLeak : ∀ x ∈ s.leaks, x.job.loc ≠ l := by
        simpa [leakAt] using leak
      cases job : liveAt s.jobs.jobs l with
      | some j =>
        have hj := List.mem_of_find?_eq_some job
        have found := List.find?_some job
        simp only [DelJob.live, Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at found
        simpa [storedDue, leakDue, pendingDue, carried, stored, idle, leak, job] using
          working j hj found.1 found.2
      | none =>
        have noJob : ∀ j ∈ s.jobs.jobs, j.phase.terminal = false → j.id.loc ≠ l := by
          intro j hj live here
          have miss := List.find?_eq_none.mp job j hj
          simp [DelJob.live, live, here] at miss
        simpa [storedDue, leakDue, pendingDue, carried, stored, idle, leak, job] using
          free noLeak noJob

/-- **The quota equation, exactly.** In every reachable state, over any
duplicate-free list of locations that includes every charged one, and with
`uploading` true exactly at the locations of uploads in progress, the
committed counter is the sizes of the objects stored outside an upload in
progress, plus the bytes of the open leak records of empty locations, plus
the reviewed sizes of the deletions that have landed and are not yet
recorded, plus what the uploading locations were charged before. The
reservation counter is the sum of the active tickets' declared sizes, and
the two counters together are within the quota. -/
theorem quota_exact (valid : tm.job.Valid) (reach : Reachable w tm s) {locs : List Loc}
    (nodup : locs.Nodup) (covers : ∀ c ∈ s.ledger, c.loc ∈ locs) {uploading : Loc → Bool}
    (decides : ∀ l, uploading l = true ↔ Uploading s l) :
    s.used = (locs.map (storedDue s uploading)).sum + (locs.map (leakDue s)).sum +
        (locs.map (pendingDue s)).sum + (locs.map (carried s uploading)).sum ∧
      s.reserved = reservedOf s.tickets ∧ s.reserved + s.used + s.held ≤ w.quota := by
  have quota := QuotaInv.reach reach
  refine ⟨?_, quota.reserved, quota.bounded⟩
  rw [quota.ledger, charged_sum locs s.ledger nodup covers,
    ← sum_map_add, ← sum_map_add, ← sum_map_add]
  congr 1
  exact List.map_congr_left fun l _ => charge_split valid reach decides l

end Hub.Cache
