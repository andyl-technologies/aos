import Hub.Cache.Objects

/-!
# Physical deletion: jobs and receipts

Collection is two decoupled halves. The logical half tombstones objects in
one database transaction (`Hub.Cache.Protocol`, the `gcApply` step). The
physical half removes bytes from each placement, one location at a time,
through durable **deletion jobs**. This module is the job and receipt rows
and the facts about them the pipeline's proofs use.

## The job is a `Hub.Job`

A deletion job is the durable job of `Hub.Job`, instantiated with

* identity `JobId`: the location and the epoch of the apply that created it,
  so it is deterministic from the action and unique across collections;
* payload: the `Identity` the complete inventory observed at that location,
  which is the only object the job may remove;
* result `Outcome`: what the placement answered;
* prerequisites: a NAR job needs the narinfo jobs of every store path that
  shares the archive on that placement.

Instantiating `Hub.Job` is what gives a running job an owner and an expiry.
The current code's `running` state has neither: every controller pass on
every replica is handed every running job, and a job whose worker cannot
finalize holds its capacity slot forever. With the claim counter of
`Hub.Job` a taken-over worker's completion is refused
(`Hub.Job.reclaim_fences_old_owner`), a claim always expires, and a job that
kills every worker is eventually recorded dead (`Hub.Job.claimed_can_exit`).

**Only success satisfies a dependency.** A NAR job is released only when
every narinfo job it needs *succeeded* (`Hub.Job.stalled_not_released`). An
abandoned or exhausted narinfo job may have left a discoverable narinfo
behind, so its NAR job is recorded dead by `cascade` and the archive stays.

## The receipt

Each attempt of a job has one request identity, `Hub.Job.Job.request`: the
job and its attempt number. A **receipt** (`object_deletion_attempts`) is
the durable record of that request:

* claiming a job and writing the receipt for its current attempt are one
  transaction;
* `flying` says a copy of the request may still land at the placement;
* `response` is the placement's answer, recorded before any presence row,
  byte total, or job state changes.

A worker that dies after sending leaves the job claimed and the receipt
without a response. The next claim is for the same attempt
(`Hub.Job.claim_keeps_request`), finds the same receipt, and sends the same
request; a placement that already deleted the object answers `notFound`,
which is the success of a request that landed before its answer was
recorded. A recorded failure starts a new attempt with a new request
identity (`Hub.Job.fail_new_request`), and the old receipt stays `flying`
until it is closed.

**Closing a receipt** is the settlement of an unknown outcome. A request may
land for as long as its signature is valid at the provider, whatever the
database says about the job. While a receipt is flying its key stays fenced:
no upload ticket may begin on it and no inventory may begin. `close` ends
the fence, and its guard is the platform assumption this module carries
(see `Receipt.flying`): a request that no worker may still send, and whose
signature has expired at the provider, can never land.

## Byte accounting

Totals are sums over job rows, never counters incremented by a handler:
`reclaimed` adds the payload size of every succeeded job and `leaked` that of
every dead one. A job succeeds at most once (`Hub.Job.result_recorded_once`),
so a retry, a `notFound` reconciliation, or two plans naming one location
cannot count a location twice, and bytes are never reported reclaimed for a
job that was abandoned.

## Theorems

* `shrink_apply`: no worker, scheduler, or operator step on the job table
  creates a job, changes a job's identity or payload, or makes a finished job
  unfinished.
* `Shrink.refl`, `Shrink.trans`: the relation composes.
* `newJob_live`: a job starts unfinished.
* `narinfoJobs_spec`, `narJobs_spec`: what the jobs an apply creates are for.
* `markDeleting_cases`: an apply changes a presence row only from `present`
  to `deleting` with the same identity.
* `openReceipt_spec`, `openReceipt_has`: what claiming does to the receipts.
* `reclaimed_append`, `leaked_append`: totals add over the table.
* `shrink_touch`, `keeps_claim`, `keeps_beat`, `keeps_complete`, `keeps_fail`,
  `keeps_lapse`, `keeps_abandon`, `keeps_release`, `keeps_cascade`: each row
  transition keeps identity and payload and revives nothing.
* `markDeleting_row`, `respondReceipt_spec`, `closeReceipt_spec`: what each
  table rewrite leaves in a row.
-/

namespace Hub.Cache

open Hub.Job (Phase)

/-! ## Rows -/

/-- The identity of a deletion job: the location it clears and the epoch of
the apply that created it. -/
structure JobId where
  /-- The location to clear. -/
  loc : Loc
  /-- The cache epoch the creating apply ran at. -/
  epoch : Nat
  deriving DecidableEq, Repr

/-- What a placement answered to a conditional delete. -/
inductive Outcome where
  /-- The named object was there and was removed. -/
  | deleted
  /-- Nothing was there. -/
  | notFound
  /-- Another object was there; nothing was removed. -/
  | preconditionFailed
  /-- The placement failed to answer usefully. -/
  | backendError
  deriving DecidableEq, Repr

/-- Whether an answer confirms the location is empty. -/
def Outcome.gone : Outcome → Bool
  | .deleted => true
  | .notFound => true
  | _ => false

/-- A deletion job row. Workers are numbered; the payload is the identity to
remove. -/
abbrev DelJob := Hub.Job.Job JobId Nat Outcome Identity

/-- The deletion job table. -/
abbrev Jobs := Hub.Job.State JobId Nat Outcome Identity

/-- A step on the deletion job table. -/
abbrev JobEvent := Hub.Job.Event JobId Nat Outcome Identity

/-- The durable record of one delete request: one attempt of one job. -/
structure Receipt where
  /-- The job. -/
  job : JobId
  /-- The attempt number; with the job it is the request identity. -/
  attempt : Nat
  /-- The identity the request names. -/
  expect : Identity
  /-- Whether a copy of the request may still land. It is set when a claim
  writes or reopens the receipt and cleared by `close`. The Hub cannot
  observe a request in flight; it clears the flag once no worker may send
  the request again and the request's signature has expired at the provider
  by more than the clock-skew bound. That such a request never lands is a
  platform assumption. -/
  flying : Bool
  /-- The placement's recorded answer. -/
  response : Option Outcome
  deriving DecidableEq, Repr

/-- Whether a job is unfinished. -/
def DelJob.live (j : DelJob) : Bool := !j.phase.terminal

/-- Whether a job is claimed by a worker. -/
def DelJob.claimed (j : DelJob) : Bool :=
  match j.phase with
  | .claimed _ _ => true
  | _ => false

/-- Whether some unfinished job clears a location with this key. -/
def liveOn (jobs : List DelJob) (k : Key) : Bool :=
  jobs.any fun j => j.live && decide (j.id.loc.key = k)

/-- Whether some request that may still land names a location with this
key. -/
def flyingOn (receipts : List Receipt) (k : Key) : Bool :=
  receipts.any fun r => r.flying && decide (r.job.loc.key = k)

/-- Whether any job is unfinished. -/
def anyLive (jobs : List DelJob) : Bool := jobs.any DelJob.live

/-- Whether any request may still land. -/
def anyFlying (receipts : List Receipt) : Bool := receipts.any Receipt.flying

/-- Whether a receipt is the record of a request. -/
def Receipt.isFor (id : JobId) (attempt : Nat) (r : Receipt) : Bool :=
  decide (r.job = id) && decide (r.attempt = attempt)

/-- The first receipt of a request. -/
def findReceipt (receipts : List Receipt) (id : JobId) (attempt : Nat) : Option Receipt :=
  receipts.find? (Receipt.isFor id attempt)

/-- The receipts after a claim: the request's receipt is written, or, when
it exists, marked as possibly in flight again and restated with the job's
payload. Its recorded answer is kept. -/
def openReceipt (receipts : List Receipt) (id : JobId) (attempt : Nat) (expect : Identity) :
    List Receipt :=
  if receipts.any (Receipt.isFor id attempt) then
    receipts.map fun r =>
      if r.isFor id attempt then { r with flying := true, expect := expect } else r
  else
    receipts ++ [{ job := id, attempt := attempt, expect := expect, flying := true,
                   response := none }]

/-- The receipts after an answer is recorded for a request. -/
def respondReceipt (receipts : List Receipt) (id : JobId) (attempt : Nat) (answer : Outcome) :
    List Receipt :=
  receipts.map fun r => if r.isFor id attempt then { r with response := some answer } else r

/-- The receipts after a request is closed. -/
def closeReceipt (receipts : List Receipt) (id : JobId) (attempt : Nat) : List Receipt :=
  receipts.map fun r => if r.isFor id attempt then { r with flying := false } else r

/-! ## The job table only shrinks -/

/-- The second table has no job the first lacks, with the same identity and
payload, and no job unfinished that was finished. -/
def Shrink (before after : List DelJob) : Prop :=
  ∀ j' ∈ after, ∃ j ∈ before, j.id = j'.id ∧ j.payload = j'.payload ∧
    (j'.phase.terminal = false → j.phase.terminal = false)

/-- A table shrinks to itself. -/
theorem Shrink.refl (jobs : List DelJob) : Shrink jobs jobs :=
  fun j hj => ⟨j, hj, rfl, rfl, id⟩

/-- Shrinking composes. -/
theorem Shrink.trans {a b c : List DelJob} (ab : Shrink a b) (bc : Shrink b c) : Shrink a c := by
  intro j'' hj''
  obtain ⟨j', hj', id', pay', live'⟩ := bc j'' hj''
  obtain ⟨j, hj, id0, pay0, live0⟩ := ab j' hj'
  exact ⟨j, hj, id0.trans id', pay0.trans pay', fun h => live0 (live' h)⟩

/-- A row transition keeps the identity and payload and leaves a finished
row finished. -/
def Keeps (f : DelJob → DelJob) : Prop :=
  ∀ j, (f j).id = j.id ∧ (f j).payload = j.payload ∧
    ((f j).phase.terminal = false → j.phase.terminal = false)

/-- Applying such a transition to the rows with one identity shrinks the
table. -/
theorem shrink_touch {f : DelJob → DelJob} (keeps : Keeps f) (jobs : List DelJob) (id : JobId) :
    Shrink jobs (jobs.map (Hub.Job.touch id f)) := by
  intro j' hj'
  obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hj'
  refine ⟨j, hj, ?_⟩
  unfold Hub.Job.touch
  split
  · obtain ⟨a, b, c⟩ := keeps j
    exact ⟨a.symm, b.symm, c⟩
  · exact ⟨rfl, rfl, fun h => h⟩

/-- Claiming keeps identity and payload and revives nothing. -/
theorem keeps_claim (tm : Hub.Job.Timing) (worker now : Nat) :
    Keeps (Hub.Job.claimRow tm worker now) := by
  intro j
  unfold Hub.Job.claimRow
  split
  · next can =>
    refine ⟨rfl, rfl, fun _ => ?_⟩
    simp only [Hub.Job.claimable, Bool.and_eq_true] at can
    cases hp : j.phase <;> simp [hp, Phase.terminal] at can ⊢
  · exact ⟨rfl, rfl, id⟩

/-- A heartbeat keeps identity and payload and revives nothing. -/
theorem keeps_beat (tm : Hub.Job.Timing) (claim now : Nat) :
    Keeps (Hub.Job.beatRow tm claim now) := by
  intro j
  unfold Hub.Job.beatRow
  split
  · next hp =>
    split
    · exact ⟨rfl, rfl, fun _ => by simp [hp, Phase.terminal]⟩
    · exact ⟨rfl, rfl, id⟩
  · exact ⟨rfl, rfl, id⟩

/-- Completion keeps identity and payload and revives nothing. -/
theorem keeps_complete (claim : Nat) (result : Outcome) (now : Nat) :
    Keeps (Hub.Job.completeRow claim result now) := by
  intro j
  unfold Hub.Job.completeRow
  split
  · exact ⟨rfl, rfl, fun h => by simp [Phase.terminal] at h⟩
  · exact ⟨rfl, rfl, id⟩

/-- A recorded failure keeps identity and payload and revives nothing. -/
theorem keeps_fail (tm : Hub.Job.Timing) (claim now : Nat) :
    Keeps (Hub.Job.failRow tm claim now) := by
  intro j
  unfold Hub.Job.failRow
  split
  · next own =>
    have live : j.phase.terminal = false := by
      simp only [Hub.Job.owned] at own
      cases hp : j.phase <;> simp [hp, Phase.terminal] at own ⊢
    split
    · exact ⟨rfl, rfl, fun _ => live⟩
    · exact ⟨rfl, rfl, fun _ => live⟩
  · exact ⟨rfl, rfl, id⟩

/-- A lapse keeps identity and payload and revives nothing. -/
theorem keeps_lapse (tm : Hub.Job.Timing) (now : Nat) : Keeps (Hub.Job.lapseRow tm now) := by
  intro j
  unfold Hub.Job.lapseRow
  split
  · exact ⟨rfl, rfl, fun h => by simp [Phase.terminal] at h⟩
  · exact ⟨rfl, rfl, id⟩

/-- An abandon keeps identity and payload and revives nothing. -/
theorem keeps_abandon (now : Nat) : Keeps (Hub.Job.abandonRow now) := by
  intro j
  unfold Hub.Job.abandonRow
  split
  · exact ⟨rfl, rfl, fun h => h⟩
  · exact ⟨rfl, rfl, fun h => by simp [Phase.terminal] at h⟩

/-- A release keeps identity and payload and revives nothing. -/
theorem keeps_release (jobs : List DelJob) : Keeps (Hub.Job.releaseRow jobs) := by
  intro j
  unfold Hub.Job.releaseRow
  split
  · next can =>
    refine ⟨rfl, rfl, fun _ => ?_⟩
    simp only [Hub.Job.releasable, Bool.and_eq_true] at can
    cases hp : j.phase <;> simp [hp, Phase.isBlocked, Phase.terminal] at can ⊢
  · exact ⟨rfl, rfl, id⟩

/-- A cascade keeps identity and payload and revives nothing. -/
theorem keeps_cascade (jobs : List DelJob) (now : Nat) : Keeps (Hub.Job.cascadeRow jobs now) := by
  intro j
  unfold Hub.Job.cascadeRow
  split
  · exact ⟨rfl, rfl, fun h => by simp [Phase.terminal] at h⟩
  · exact ⟨rfl, rfl, id⟩

/-- Whether a job-table step creates a job. -/
def isSubmit : JobEvent → Bool
  | .submit _ _ _ => true
  | _ => false

/-- **Workers, the scheduler, and operators only move jobs forward.** Every
step on the job table other than a submit leaves each job's identity and
payload alone, creates no job, and never makes a finished job unfinished. -/
theorem shrink_apply (tm : Hub.Job.Timing) (s : Jobs) {e : JobEvent} (h : isSubmit e = false) :
    Shrink s.jobs (Hub.Job.apply tm s e).jobs := by
  cases e with
  | submit => cases h
  | release id => exact shrink_touch (keeps_release s.jobs) s.jobs id
  | claim id worker now => exact shrink_touch (keeps_claim tm worker now) s.jobs id
  | heartbeat id claim now => exact shrink_touch (keeps_beat tm claim now) s.jobs id
  | complete id claim result now => exact shrink_touch (keeps_complete claim result now) s.jobs id
  | fail id claim now => exact shrink_touch (keeps_fail tm claim now) s.jobs id
  | lapse id now => exact shrink_touch (keeps_lapse tm now) s.jobs id
  | cascade id now => exact shrink_touch (keeps_cascade s.jobs now) s.jobs id
  | abandon id now => exact shrink_touch (keeps_abandon now) s.jobs id
  | prune id now =>
    intro j' hj'
    simp only [Hub.Job.apply, List.mem_filter] at hj'
    exact ⟨j', hj'.1, rfl, rfl, fun h => h⟩
  | crash worker => exact Shrink.refl _

/-! ## The jobs an apply creates -/

/-- A new job: ready when it needs nothing, blocked otherwise. This is the
row `Hub.Job`'s submit step writes. -/
def newJob (id : JobId) (expect : Identity) (needs : List JobId) : DelJob :=
  { id := id, payload := expect, needs := needs,
    phase := if needs.isEmpty then .pending else .blocked,
    attempt := 0, claims := 0, finished := none, recorded := [] }

/-- A new job is unfinished. -/
theorem newJob_live (id : JobId) (expect : Identity) (needs : List JobId) :
    (newJob id expect needs).phase.terminal = false := by
  unfold newJob
  split <;> rfl

/-- The narinfo jobs for the collected hashes: one for each placement where
a complete inventory observed the narinfo. They need nothing. -/
def narinfoJobs (presence : Loc → Pres) (epoch : Nat) (hashes : List Hash) : List DelJob :=
  hashes.flatMap fun h =>
    Placement.all.filterMap fun p =>
      match presence ⟨p, .narinfo h⟩ with
      | .present i => some (newJob ⟨⟨p, .narinfo h⟩, epoch⟩ i [])
      | _ => none

/-- Whether a store path's narinfo at a placement is gone or is being
removed by an unfinished job. -/
def narinfoSettling (presence : Loc → Pres) (jobs : List DelJob) (p : Placement) (h : Hash) :
    Bool :=
  decide (presence ⟨p, .narinfo h⟩ = .missing) ||
    jobs.any fun j => j.live && decide (j.id.loc = ⟨p, .narinfo h⟩)

/-- Whether an archive at a placement may be scheduled for deletion: every
catalogued store path that shares it is tombstoned, and each one's narinfo
on that placement is gone or has an unfinished job. -/
def narClear (w : World) (objects : List Obj) (presence : Loc → Pres) (jobs : List DelJob)
    (p : Placement) (n : NarId) : Bool :=
  objects.all fun o =>
    !decide (w.narOf o.hash = n) || (!o.active && narinfoSettling presence jobs p o.hash)

/-- The unfinished narinfo jobs, on a placement, of store paths that share an
archive. A NAR job needs every one of them to succeed. -/
def narNeeds (w : World) (jobs : List DelJob) (p : Placement) (n : NarId) : List JobId :=
  (jobs.filter fun j =>
    j.live && decide (j.id.loc.placement = p) &&
      match j.id.loc.key with
      | .narinfo h => decide (w.narOf h = n)
      | .nar _ => false).map (·.id)

/-- The NAR jobs an apply creates, given the catalog after tombstoning and
the job table after the narinfo jobs were added: for each archive of a
tombstoned object and each placement that holds it, a job, if the archive is
clear there. Archives of earlier tombstones are retried by every apply, so an
archive whose narinfo deletions finished late is still collected. -/
def narJobs (w : World) (objects : List Obj) (presence : Loc → Pres) (jobs : List DelJob)
    (epoch : Nat) : List DelJob :=
  ((objects.filter fun o => !o.active).map fun o => w.narOf o.hash).eraseDups.flatMap fun n =>
    Placement.all.filterMap fun p =>
      match presence ⟨p, .nar n⟩ with
      | .present i =>
        if narClear w objects presence jobs p n then
          some (newJob ⟨⟨p, .nar n⟩, epoch⟩ i (narNeeds w jobs p n))
        else none
      | _ => none

/-- What a narinfo job created by an apply is: an unfinished job of that
epoch for a collected hash, at a location the inventory saw holding exactly
the job's payload. -/
theorem narinfoJobs_spec {presence : Loc → Pres} {epoch : Nat} {hashes : List Hash} {j : DelJob}
    (mem : j ∈ narinfoJobs presence epoch hashes) :
    j.id.epoch = epoch ∧ j.phase.terminal = false ∧ presence j.id.loc = .present j.payload ∧
      ∃ h ∈ hashes, j.id.loc.key = .narinfo h := by
  simp only [narinfoJobs, List.mem_flatMap, List.mem_filterMap] at mem
  obtain ⟨h, hh, p, _, made⟩ := mem
  cases hp : presence ⟨p, .narinfo h⟩ with
  | missing => simp [hp] at made
  | deleting i => simp [hp] at made
  | present i =>
    simp only [hp, Option.some.injEq] at made
    subst made
    exact ⟨rfl, newJob_live _ _ _, hp, h, hh, rfl⟩

/-- What a NAR job created by an apply is: an unfinished job of that epoch,
at a location the inventory saw holding exactly the job's payload, for an
archive every catalogued sharer of which is tombstoned. -/
theorem narJobs_spec {w : World} {objects : List Obj} {presence : Loc → Pres}
    {jobs : List DelJob} {epoch : Nat} {j : DelJob}
    (mem : j ∈ narJobs w objects presence jobs epoch) :
    j.id.epoch = epoch ∧ j.phase.terminal = false ∧ presence j.id.loc = .present j.payload ∧
      ∃ n, j.id.loc.key = .nar n ∧ ∀ o ∈ objects, w.narOf o.hash = n → o.active = false := by
  simp only [narJobs, List.mem_flatMap, List.mem_filterMap] at mem
  obtain ⟨n, _, p, _, made⟩ := mem
  cases hp : presence ⟨p, .nar n⟩ with
  | missing => simp [hp] at made
  | deleting i => simp [hp] at made
  | present i =>
    simp only [hp] at made
    split at made
    · next clear =>
      simp only [Option.some.injEq] at made
      subst made
      refine ⟨rfl, newJob_live _ _ _, hp, n, rfl, fun o ho share => ?_⟩
      simp only [narClear, List.all_eq_true, Bool.or_eq_true, Bool.not_eq_true',
        decide_eq_false_iff_not, Bool.and_eq_true] at clear
      rcases clear o ho with no | ⟨dead, _⟩
      · exact absurd share no
      · exact dead
    · cases made

/-- The presence rows after an apply: each new job's location is marked
`deleting` with the job's payload. -/
def markDeleting (presence : Loc → Pres) (rows : List DelJob) : Loc → Pres :=
  fun l =>
    match rows.find? fun j => decide (j.id.loc = l) with
    | some j => .deleting j.payload
    | none => presence l

/-- An apply changes a presence row only from `present` to `deleting`, and
keeps the identity. -/
theorem markDeleting_cases {presence : Loc → Pres} {rows : List DelJob}
    (seen : ∀ j ∈ rows, presence j.id.loc = .present j.payload) (l : Loc) :
    markDeleting presence rows l = presence l ∨
      ∃ i, presence l = .present i ∧ markDeleting presence rows l = .deleting i := by
  unfold markDeleting
  cases h : rows.find? fun j => decide (j.id.loc = l) with
  | none => exact .inl rfl
  | some j =>
    have hj := List.mem_of_find?_eq_some h
    have at_l : j.id.loc = l := by simpa using List.find?_some h
    exact .inr ⟨j.payload, at_l ▸ seen j hj, rfl⟩

/-- Every new job's location is marked `deleting` with some new job's
payload, which is the identity the inventory saw there. -/
theorem markDeleting_row {presence : Loc → Pres} {rows : List DelJob}
    (seen : ∀ j ∈ rows, presence j.id.loc = .present j.payload) {j : DelJob} (hj : j ∈ rows) :
    markDeleting presence rows j.id.loc = .deleting j.payload := by
  rcases markDeleting_cases seen j.id.loc with same | ⟨i, was, now⟩
  · unfold markDeleting at same
    cases h : rows.find? fun x => decide (x.id.loc = j.id.loc) with
    | none =>
      have := List.find?_eq_none.mp h j hj
      simp at this
    | some x =>
      have hx := List.mem_of_find?_eq_some h
      have at_l : x.id.loc = j.id.loc := by simpa using List.find?_some h
      have px := seen x hx
      rw [at_l, seen j hj] at px
      simp only [Pres.present.injEq] at px
      simp [markDeleting, h, px]
  · rw [seen j hj] at was
    simp only [Pres.present.injEq] at was
    rw [now, was]

/-! ## Receipts -/

/-- After a claim, every receipt is an old one, untouched, or the claimed
request's receipt: in flight, naming the job's payload, with whatever answer
that request already had. -/
theorem openReceipt_spec {receipts : List Receipt} {id : JobId} {attempt : Nat}
    {expect : Identity} {r : Receipt} (mem : r ∈ openReceipt receipts id attempt expect) :
    r ∈ receipts ∨
      (r.job = id ∧ r.attempt = attempt ∧ r.expect = expect ∧
        (r.response = none ∨ ∃ old ∈ receipts, old.job = id ∧ r.response = old.response)) := by
  unfold openReceipt at mem
  split at mem
  · obtain ⟨old, hold, rfl⟩ := List.mem_map.mp mem
    by_cases h : old.isFor id attempt = true
    · have both : old.job = id ∧ old.attempt = attempt := by
        simpa [Receipt.isFor] using h
      refine .inr ?_
      split
      · exact ⟨both.1, both.2, rfl, .inr ⟨old, hold, both.1, rfl⟩⟩
      · contradiction
    · exact .inl (by simpa [h] using hold)
  · rcases List.mem_append.mp mem with old | new
    · exact .inl old
    · simp only [List.mem_singleton] at new
      subst new
      exact .inr ⟨rfl, rfl, rfl, .inl rfl⟩

/-- After a claim, the claimed request has a receipt. -/
theorem openReceipt_has (receipts : List Receipt) (id : JobId) (attempt : Nat)
    (expect : Identity) :
    ∃ r ∈ openReceipt receipts id attempt expect, r.isFor id attempt = true ∧ r.flying = true := by
  unfold openReceipt
  split
  · next has =>
    obtain ⟨old, hold, isFor⟩ := List.any_eq_true.mp has
    refine ⟨_, List.mem_map.mpr ⟨old, hold, rfl⟩, ?_⟩
    split
    · exact ⟨isFor, rfl⟩
    · contradiction
  · exact ⟨_, List.mem_append.mpr (.inr (List.mem_singleton.mpr rfl)), by simp [Receipt.isFor], rfl⟩

/-- Recording an answer keeps each receipt's request, expectation, and
flight. -/
theorem respondReceipt_spec {receipts : List Receipt} {id : JobId} {attempt : Nat}
    {answer : Outcome} {r : Receipt} (mem : r ∈ respondReceipt receipts id attempt answer) :
    ∃ old ∈ receipts, r.job = old.job ∧ r.attempt = old.attempt ∧ r.expect = old.expect ∧
      r.flying = old.flying ∧
      (r.response = old.response ∨ (r.response = some answer ∧ old.isFor id attempt = true)) := by
  obtain ⟨old, hold, rfl⟩ := List.mem_map.mp mem
  refine ⟨old, hold, ?_⟩
  by_cases h : old.isFor id attempt = true
  · simp [h]
  · simp [h]

/-- Closing keeps each receipt's request, expectation, and answer, and
leaves no receipt flying that was not. -/
theorem closeReceipt_spec {receipts : List Receipt} {id : JobId} {attempt : Nat} {r : Receipt}
    (mem : r ∈ closeReceipt receipts id attempt) :
    ∃ old ∈ receipts, r.job = old.job ∧ r.attempt = old.attempt ∧ r.expect = old.expect ∧
      r.response = old.response ∧ (r.flying = true → old.flying = true) := by
  obtain ⟨old, hold, rfl⟩ := List.mem_map.mp mem
  refine ⟨old, hold, ?_⟩
  by_cases h : old.isFor id attempt = true
  · simp [h]
  · simp [h]

/-! ## Byte accounting -/

/-- The bytes confirmed removed: the payload sizes of the succeeded jobs. -/
def reclaimed (jobs : List DelJob) : Nat :=
  (jobs.map fun j => if j.phase.isSucceeded then j.payload.size else 0).sum

/-- The bytes that may remain: the payload sizes of the dead jobs, whether
abandoned, exhausted, or stalled behind a dead prerequisite. -/
def leaked (jobs : List DelJob) : Nat :=
  (jobs.map fun j => if j.phase.isDead then j.payload.size else 0).sum

/-- The reclaimed total adds over the table. -/
theorem reclaimed_append (a b : List DelJob) : reclaimed (a ++ b) = reclaimed a + reclaimed b := by
  simp [reclaimed]

/-- The leaked total adds over the table. -/
theorem leaked_append (a b : List DelJob) : leaked (a ++ b) = leaked a + leaked b := by
  simp [leaked]

end Hub.Cache
