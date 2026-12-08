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
* prerequisites: a job needs the narinfo job, on the same placement, of
  every store path that needs its key beside its own narinfo. For an archive
  those are the store paths that share it; for a narinfo they are the store
  paths that refer to it. Deletion is top-down in the job graph itself.

Instantiating `Hub.Job` is what gives a running job an owner and an expiry.
The current code's `running` state has neither: every controller pass on
every replica is handed every running job, and a job whose worker cannot
finalize holds its capacity slot forever. With the claim counter of
`Hub.Job` a taken-over worker's completion is refused
(`Hub.Job.reclaim_fences_old_owner`), a claim always expires, and a job that
kills every worker is eventually recorded dead (`Hub.Job.claimed_can_exit`).

**Only success satisfies a dependency.** A job is released only when every
narinfo job it needs *succeeded* (`Hub.Job.stalled_not_released`). An
abandoned or exhausted narinfo job may have left a discoverable narinfo
behind, so every job that waited for it, the archive's and those of the
store paths it refers to, is recorded dead by `cascade`, and their bytes
stay. A job that can never run does not stay unfinished: it would otherwise
hold the next inventory off for ever.

**Jobs are created in order.** `keyJobs` walks the keys an apply deletes,
the narinfos referrers first and then the archives, and computes each key's
jobs against the table that already holds the jobs of the keys before it.
A job is created for a location only if the key is *clear* there
(`keyClear`): every catalogued store path that needs the key is tombstoned
and its narinfo on that placement is confirmed gone or has an unfinished job,
which becomes a prerequisite. A key that is not clear gets no job in this
apply; its bytes stay, the next inventory finds them, and a later apply
tries again. So a job is never created that could not be claimed once its
prerequisites succeed, and a prerequisite always exists before the job that
names it.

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

## Leak records

When a job goes dead its bytes may still be at the placement. The step that
makes it dead writes a **leak record** (`Leak`): the location, the size, and
the reason. The record is its own row. Pruning the job row does not remove
it, and what settles it is an observation of the location: the next
inventory, or an operator's write-off, either of which returns the
location's quota charge only when the location is found empty
(`Hub.Cache.Protocol`).

A location has at most one open leak record (`recordLeaks`). If a job dies
at a location that already has one, the new record replaces it: the record
says how many bytes the location is charged for a deletion that was given
up, and that is one number per location, so a sum over the open records
counts no location twice.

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
* `keyRow_some`, `mem_keyRows`, `mem_keyJobs`, `keyJobs_spec`: what the jobs an apply
  creates are for, and against which table each was computed.
* `markDeleting_cases`: an apply changes a presence row only from `present`
  to `deleting` with the same identity.
* `openReceipt_spec`, `openReceipt_has`: what claiming does to the receipts.
* `leakRow_some`: what a written leak record says of its job.
* `jobLeaks_quiet`: only a step that can make a job dead writes a leak
  record.
* `recordLeaks_nil`, `mem_recordLeaks_new`, `mem_recordLeaks`,
  `recordLeaks_keeps`: a new leak record replaces the open record of its
  location and no other; a leaked location stays on record.
* `reclaimed_append`, `leaked_append`: totals add over the table.
* `shrink_touch`, `keeps_claim`, `keeps_beat`, `keeps_complete`, `keeps_fail`,
  `keeps_lapse`, `keeps_abandon`, `keeps_release`, `keeps_cascade`: each row
  transition keeps identity and payload and revives nothing.
* `markDeleting_row`, `respondReceipt_spec`, `closeReceipt_spec`: what each
  table rewrite leaves in a row.
-/

namespace Hub.Cache

variable [Placements]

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

/-- Whether a store path's narinfo at a placement is gone or is being
removed by an unfinished job. -/
def narinfoSettling (presence : Loc → Pres) (jobs : List DelJob) (p : Placement) (h : Hash) :
    Bool :=
  decide (presence ⟨p, .narinfo h⟩ = .missing) ||
    jobs.any fun j => j.live && decide (j.id.loc = ⟨p, .narinfo h⟩)

/-- Whether a key is an archive's. -/
def Key.isNar : Key → Bool
  | .nar _ => true
  | .narinfo _ => false

/-- Whether a key at a placement may be scheduled for deletion: every
catalogued store path that needs the key beside its narinfo (the paths
sharing an archive, or the paths referring to a narinfo) is tombstoned, and
each one's narinfo on that placement is gone or has an unfinished job. -/
def keyClear (w : World) (objects : List Obj) (presence : Loc → Pres) (jobs : List DelJob)
    (p : Placement) (k : Key) : Bool :=
  objects.all fun o =>
    !decide (k ∈ needs w o.hash) || (!o.active && narinfoSettling presence jobs p o.hash)

/-- The unfinished narinfo jobs, on a placement, of the store paths that
need a key. The key's own job needs every one of them to succeed. -/
def keyNeeds (w : World) (jobs : List DelJob) (p : Placement) (k : Key) : List JobId :=
  (jobs.filter fun j =>
    j.live && decide (j.id.loc.placement = p) &&
      match j.id.loc.key with
      | .narinfo h => decide (k ∈ needs w h)
      | .nar _ => false).map (·.id)

/-- The job an apply creates for one key on one placement, given the job
table so far: a job, if a complete inventory observed the key there, no
upload holds the key, no unfinished job already targets the location, and
the key is clear there. With `topDown` off a narinfo is not made to wait for
the store paths that refer to it, which is the current code's rule. -/
def keyRow (w : World) (objects : List Obj) (presence : Loc → Pres) (epoch : Nat)
    (topDown : Bool) (held : Key → Bool) (acc : List DelJob) (k : Key) (p : Placement) :
    Option DelJob :=
  match presence ⟨p, k⟩ with
  | .present i =>
    if !held k && !(acc.any fun j => j.live && decide (j.id.loc = ⟨p, k⟩)) &&
        (!(topDown || k.isNar) || keyClear w objects presence acc p k) then
      some (newJob ⟨⟨p, k⟩, epoch⟩ i (if topDown || k.isNar then keyNeeds w acc p k else []))
    else none
  | _ => none

/-- The jobs an apply creates for one key: one for each placement where
`keyRow` makes one. -/
def keyRows (w : World) (objects : List Obj) (presence : Loc → Pres) (epoch : Nat)
    (topDown : Bool) (held : Key → Bool) (acc : List DelJob) (k : Key) : List DelJob :=
  Placement.all.filterMap (keyRow w objects presence epoch topDown held acc k)

/-- The jobs an apply creates for a list of keys, in order. Each key's jobs
are computed against the table that already holds the jobs of the keys
before it, so a job's prerequisites always exist when it is created. An
apply lists the narinfo keys of what it tombstones, referrers first, and
then the archives. -/
def keyJobs (w : World) (objects : List Obj) (presence : Loc → Pres) (epoch : Nat)
    (topDown : Bool) (held : Key → Bool) : List DelJob → List Key → List DelJob
  | _, [] => []
  | acc, k :: rest =>
    keyRows w objects presence epoch topDown held acc k ++
      keyJobs w objects presence epoch topDown held
        (acc ++ keyRows w objects presence epoch topDown held acc k) rest

/-- What the job created for a key on a placement is, under the specified
rule. -/
theorem keyRow_some {w : World} {objects : List Obj} {presence : Loc → Pres} {epoch : Nat}
    {held : Key → Bool} {acc : List DelJob} {k : Key} {p : Placement} {j : DelJob}
    (made : keyRow w objects presence epoch true held acc k p = some j) :
    ∃ i, j = newJob ⟨⟨p, k⟩, epoch⟩ i (keyNeeds w acc p k) ∧ presence ⟨p, k⟩ = .present i ∧
      held k = false ∧ (∀ x ∈ acc, x.phase.terminal = false → x.id.loc ≠ ⟨p, k⟩) ∧
      keyClear w objects presence acc p k = true := by
  unfold keyRow at made
  cases hp : presence ⟨p, k⟩ with
  | missing => simp [hp] at made
  | deleting i => simp [hp] at made
  | present i =>
    simp only [hp] at made
    split at made
    · next ok =>
      simp only [Option.some.injEq] at made
      simp only [Bool.true_or, Bool.not_true, Bool.false_or, Bool.and_eq_true, Bool.not_eq_true',
        List.any_eq_false, decide_eq_true_eq, not_and, DelJob.live] at ok
      refine ⟨i, by simpa using made.symm, rfl, ok.1.1, fun x hx live => ?_, ok.2⟩
      exact ok.1.2 x hx live
    · cases made

/-- What a job created for a key is, under the specified rule. -/
theorem mem_keyRows {w : World} {objects : List Obj} {presence : Loc → Pres} {epoch : Nat}
    {held : Key → Bool} {acc : List DelJob} {k : Key} {j : DelJob}
    (mem : j ∈ keyRows w objects presence epoch true held acc k) :
    ∃ p i, j = newJob ⟨⟨p, k⟩, epoch⟩ i (keyNeeds w acc p k) ∧ presence ⟨p, k⟩ = .present i ∧
      held k = false ∧ (∀ x ∈ acc, x.phase.terminal = false → x.id.loc ≠ ⟨p, k⟩) ∧
      keyClear w objects presence acc p k = true := by
  simp only [keyRows, List.mem_filterMap] at mem
  obtain ⟨p, _, made⟩ := mem
  exact ⟨p, keyRow_some made⟩

/-- Every job created for a list of keys was created for one of them,
against the table extended by jobs created before it. -/
theorem mem_keyJobs {w : World} {objects : List Obj} {presence : Loc → Pres} {epoch : Nat}
    {topDown : Bool} {held : Key → Bool} {j : DelJob} :
    ∀ {keys : List Key} {acc : List DelJob},
      j ∈ keyJobs w objects presence epoch topDown held acc keys →
      ∃ before k, k ∈ keys ∧ j ∈ keyRows w objects presence epoch topDown held (acc ++ before) k ∧
        ∀ x ∈ before, x ∈ keyJobs w objects presence epoch topDown held acc keys
  | [], _, mem => nomatch mem
  | k :: rest, acc, mem => by
    simp only [keyJobs, List.mem_append] at mem
    rcases mem with here | later
    · exact ⟨[], k, List.mem_cons_self, by simpa using here, fun _ h => nomatch h⟩
    · obtain ⟨before, k', hk', made, sub⟩ := mem_keyJobs later
      refine ⟨keyRows w objects presence epoch topDown held acc k ++ before, k',
        List.mem_cons_of_mem _ hk', by simpa [List.append_assoc] using made, fun x hx => ?_⟩
      simp only [keyJobs, List.mem_append]
      rcases List.mem_append.mp hx with first | rest'
      · exact .inl first
      · exact .inr (sub x rest')

/-- What a job created by an apply is: an unfinished job of that epoch, for
one of the listed keys, at a location the inventory saw holding exactly the
job's payload, under no upload, and such that every catalogued store path
needing the key is tombstoned. -/
theorem keyJobs_spec {w : World} {objects : List Obj} {presence : Loc → Pres} {epoch : Nat}
    {held : Key → Bool} {acc : List DelJob} {keys : List Key} {j : DelJob}
    (mem : j ∈ keyJobs w objects presence epoch true held acc keys) :
    j.id.epoch = epoch ∧ j.phase.terminal = false ∧ presence j.id.loc = .present j.payload ∧
      j.id.loc.key ∈ keys ∧ held j.id.loc.key = false ∧
      ∀ o ∈ objects, j.id.loc.key ∈ needs w o.hash → o.active = false := by
  obtain ⟨before, k, hk, made, _⟩ := mem_keyJobs mem
  obtain ⟨p, i, rfl, seen, free, _, clear⟩ := mem_keyRows made
  refine ⟨rfl, newJob_live _ _ _, seen, hk, free, fun o ho need => ?_⟩
  simp only [keyClear, List.all_eq_true, Bool.or_eq_true, Bool.not_eq_true',
    decide_eq_false_iff_not, Bool.and_eq_true] at clear
  rcases clear o ho with no | ⟨dead, _⟩
  · exact absurd need no
  · exact dead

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

/-! ## Leak records -/

/-- The durable record of a deletion that was given up: the job went dead,
by exhaustion, by an operator's abandon, or behind a dead prerequisite, and
the bytes may still be at the placement. It is written in the step that
makes the job dead and does not depend on the job row, so pruning the job
loses nothing. -/
structure Leak where
  /-- The job that was given up; its location is the placement and key. -/
  job : JobId
  /-- The size of the object the job was to remove. -/
  bytes : Nat
  /-- Why the job is dead. -/
  reason : Hub.Job.Death
  deriving DecidableEq, Repr

/-- The row transition of a step that can make a job dead; the identity for
every other step. -/
def deathRow (tm : Hub.Job.Timing) (jobs : List DelJob) : JobEvent → DelJob → DelJob
  | .fail id claim now => Hub.Job.touch id (Hub.Job.failRow tm claim now)
  | .lapse id now => Hub.Job.touch id (Hub.Job.lapseRow tm now)
  | .cascade id now => Hub.Job.touch id (Hub.Job.cascadeRow jobs now)
  | .abandon id now => Hub.Job.touch id (Hub.Job.abandonRow now)
  | _ => id

/-- The leak record a step on the job table writes for one row: a record
with the job's identity, its payload's size, and the reason, if the step
makes the row dead and it was not dead before. -/
def leakRow (tm : Hub.Job.Timing) (jobs : List DelJob) (e : JobEvent) (j : DelJob) :
    Option Leak :=
  match (deathRow tm jobs e j).phase with
  | .dead reason => if j.phase.isDead then none else some ⟨j.id, j.payload.size, reason⟩
  | _ => none

/-- The leak records a step on the job table writes: one for each job the
step makes dead. -/
def jobLeaks (tm : Hub.Job.Timing) (jobs : List DelJob) (e : JobEvent) : List Leak :=
  jobs.filterMap (leakRow tm jobs e)

/-- What a written leak record says: the row was not dead, the step made it
dead, and the record carries the row's identity and its payload's size. -/
theorem leakRow_some {tm : Hub.Job.Timing} {jobs : List DelJob} {e : JobEvent} {j : DelJob}
    {x : Leak} (made : leakRow tm jobs e j = some x) :
    j.phase.isDead = false ∧ x.job = j.id ∧ x.bytes = j.payload.size ∧
      (deathRow tm jobs e j).phase = .dead x.reason := by
  unfold leakRow at made
  cases hp : (deathRow tm jobs e j).phase with
  | dead reason =>
    simp only [hp] at made
    cases alive : j.phase.isDead with
    | true => simp [alive] at made
    | false =>
      simp only [alive, Bool.false_eq_true, ite_false, Option.some.injEq] at made
      subst made
      exact ⟨rfl, rfl, rfl, rfl⟩
  | _ => simp [hp] at made

/-- A step that is not a failure, a lapse, a cascade, or an abandon makes no
job dead and writes no leak record. -/
theorem jobLeaks_quiet {tm : Hub.Job.Timing} {jobs : List DelJob} {e : JobEvent}
    (quiet : ∀ j, deathRow tm jobs e j = j) : jobLeaks tm jobs e = [] := by
  refine List.filterMap_eq_nil_iff.mpr fun j _ => ?_
  unfold leakRow
  rw [quiet j]
  cases hp : j.phase <;> simp [Phase.isDead]

/-- Whether some leak record names a location. -/
def leakedAt (leaks : List Leak) (loc : Loc) : Bool :=
  leaks.any fun x => decide (x.job.loc = loc)

/-- The leak records after a step that makes jobs dead. A location has at
most one open record: a new record replaces the open record of its location,
and every other record is kept. -/
def recordLeaks (leaks new : List Leak) : List Leak :=
  (leaks.filter fun x => !leakedAt new x.job.loc) ++ new

/-- A step that makes no job dead leaves the leak records alone. -/
@[simp] theorem recordLeaks_nil (leaks : List Leak) : recordLeaks leaks [] = leaks := by
  simp [recordLeaks, leakedAt]

/-- Every new record is written. -/
theorem mem_recordLeaks_new {leaks new : List Leak} {x : Leak} (mem : x ∈ new) :
    x ∈ recordLeaks leaks new :=
  List.mem_append_right _ mem

/-- A record after the step is a new one, or an old one whose location has
no new record. -/
theorem mem_recordLeaks {leaks new : List Leak} {x : Leak} (mem : x ∈ recordLeaks leaks new) :
    (x ∈ leaks ∧ ∀ y ∈ new, y.job.loc ≠ x.job.loc) ∨ x ∈ new := by
  rcases List.mem_append.mp mem with old | fresh
  · obtain ⟨was, apart⟩ := List.mem_filter.mp old
    simp only [leakedAt, Bool.not_eq_true', List.any_eq_false, decide_eq_true_eq] at apart
    exact .inl ⟨was, apart⟩
  · exact .inr fresh

/-- **A leaked location stays on record.** A location with a leak record
before the step has one after it: the old record, or the new one that
replaced it. -/
theorem recordLeaks_keeps {leaks new : List Leak} {x : Leak} (mem : x ∈ leaks) :
    ∃ y ∈ recordLeaks leaks new, y.job.loc = x.job.loc := by
  cases replaced : leakedAt new x.job.loc with
  | false => exact ⟨x, List.mem_append_left _ (List.mem_filter.mpr ⟨mem, by simp [replaced]⟩), rfl⟩
  | true =>
    simp only [leakedAt, List.any_eq_true, decide_eq_true_eq] at replaced
    obtain ⟨y, hy, same⟩ := replaced
    exact ⟨y, List.mem_append_right _ hy, same⟩

/-- The bytes recorded as leaked. -/
def leakedBytes (leaks : List Leak) : Nat :=
  (leaks.map (·.bytes)).sum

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
