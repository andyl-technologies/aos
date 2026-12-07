import Hub.Cache.Protocol
import Hub.Sql.Guard

/-!
# The cache pipeline: deciding steps, and what backs each guard

`check` decides whether a step of `Hub.Cache.Protocol` is allowed and names
the reason when it is not. `trace` replays a list of steps, recording each
verdict; a refused step changes nothing and the replay continues. The
reference executable calls these and nothing else.

## What backs each guard

The model takes one transaction as one atomic step. That is exact where
transactions run one at a time (SQLite, a Durable Object). On PostgreSQL at
its default isolation level each statement of a transaction reads its own
snapshot, so a guard is only as good as what holds it true until commit.
`guards` lists every guard of every step that reads something other than
the row its own statement writes, with its backing in the vocabulary of
`Hub.Sql.Guard`; `guards_backed` checks that none is left unprotected.

The rule that makes this work is one sentence: **every cache-scoped
transaction whose guards read another table locks the cache's
collection-state row (`cache_gc_state`) in its first statement**, by the
epoch compare-and-swap when it advances the epoch and by a no-op update
otherwise. All the "no such row exists" checks between tickets, inventory,
marks, apply, and deletion claims are then facts protected by one shared
guard row, which is the lock-first repair of
`Hub.Sql.WriteSkew.lockFirst_exclusive`. In the current code the apply
transaction reads "no ticket holds" in the statement *before* the one that
touches the collection-state row, and that ordering is the write skew.

Guards on the row a statement itself updates (a ticket's phase, a refresh's
owner, a job's claim number, a plan's `applied` flag) are compare-and-swaps
and are not listed one by one.

## Theorems

* `check_sound`, `check_complete`: the decision accepts exactly the allowed
  steps.
* `replay_reaches`, `trace_reaches`: a replay takes only steps of the
  protocol, so every theorem about reachable states holds of its result.
* `guards_backed`: every listed guard is backed.
* `replayFrom_reaches`: the same for a replay numbered from any index.
-/

namespace Hub.Cache

variable [Placements]

/-! ## Refusals -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- A row with this identity exists. -/
  | duplicate
  /-- Another ticket is active on the key. -/
  | keyBusy
  /-- Reserved, committed, and held bytes would exceed the quota. -/
  | quotaExceeded
  /-- Fewer bytes are held than the step returns. -/
  | notHeld
  /-- The key, or the NAR its narinfo names, has an unfinished deletion job
  or a delete request that may still land. -/
  | deletionActive
  /-- A narinfo ticket was requested before its NAR is on the placement. -/
  | narMissing
  /-- No ticket has this identity. -/
  | noSuchTicket
  /-- The ticket is not active. -/
  | ticketNotActive
  /-- Completion: no upload under the ticket was observed. -/
  | notWritten
  /-- Recovery: the ticket has not expired by this clock. -/
  | notExpired
  /-- Abort: an upload under the ticket reached the placement. -/
  | alreadyWritten
  /-- Prune: the ticket still holds, or its retention has not passed. -/
  | ticketRetained
  /-- Inventory begin: an attempt is building and its lease has not expired
  by this clock. -/
  | inventoryBusy
  /-- A deletion job is unfinished or a delete request may still land. -/
  | deletionDraining
  /-- No inventory attempt is building. -/
  | noInventory
  /-- The token is not the building attempt's. The caller was taken over. -/
  | staleToken
  /-- The scanner's lease has expired by its own clock. -/
  | leaseExpired
  /-- Publish: some placement has not been scanned. -/
  | scanIncomplete
  /-- Reap: the lease has not expired by this clock. -/
  | leaseLive
  /-- A root step was refused. -/
  | roots (why : Roots.Refusal)
  /-- Reap: a ticket that is active or uncovered guards the tombstone's
  narinfo. An apply is never refused for a ticket; it skips the candidate. -/
  | ticketsHold
  /-- No inventory generation has been published. -/
  | neverInventoried
  /-- No building mark generation has this identity. -/
  | noSuchMark
  /-- The cache epoch moved since the mark or plan was built. -/
  | staleEpoch
  /-- The marked set fails validation against the recorded roots. -/
  | markInvalid
  /-- There is no head mark generation. -/
  | noMark
  /-- The head mark generation has coverage errors. -/
  | markUnclean
  /-- A candidate is marked, not active, or changed since it was read. -/
  | candidateIneligible
  /-- A candidate's unreferenced grace has not passed by this clock. -/
  | graceNotElapsed
  /-- Plan: an active object outside the plan refers to a candidate. -/
  | referrerLive
  /-- No plan has this identity. -/
  | noSuchPlan
  /-- The plan was already applied. -/
  | planApplied
  /-- The plan has expired by this clock. -/
  | planExpired
  /-- The head mark generation is not the one the plan was built on. -/
  | markSuperseded
  /-- Acknowledge: destruction is already enabled. -/
  | alreadyEnabled
  /-- Apply: destruction has not been acknowledged. -/
  | destructionDisabled
  /-- Apply: a claim already exists for this epoch. -/
  | epochClaimed
  /-- An inventory attempt is building. -/
  | inventoryBuilding
  /-- A live subscription has not refreshed to the registry's current
  index. -/
  | rootsStale
  /-- Prune: the plan's retention has not passed. -/
  | planRetained
  /-- Prune: a claim still refers to the plan. -/
  | planClaimed
  /-- No claim exists for this epoch. -/
  | noSuchClaim
  /-- Prune: a deletion job of the claim's epoch remains. -/
  | claimHasJobs
  /-- The job table refused the step. -/
  | job (why : Hub.Job.Refusal)
  /-- Jobs are created only by apply. -/
  | notSubmittable
  /-- Claim of a NAR job: a store path sharing the archive still has a
  narinfo on the placement, or one not confirmed missing. -/
  | narinfoPresent
  /-- Complete or fail: no answer is recorded for the current request. -/
  | noResponse
  /-- Complete: the recorded answer does not confirm the object is gone, or
  is not the one presented. -/
  | responseNotSuccess
  /-- Fail: the recorded answer confirms the object is gone. -/
  | responseNotFailure
  /-- Prune: receipts of the job remain. -/
  | receiptsRemain
  /-- No receipt exists for this request. -/
  | noSuchReceipt
  /-- Land or close: the request is not in flight. -/
  | notFlying
  /-- No job has this identity. -/
  | noSuchJob
  /-- Respond: the job is not claimed under this claim number. -/
  | notOwner
  /-- Respond: an answer is already recorded for the request. -/
  | alreadyAnswered
  /-- Respond: the placement could not have given this answer. -/
  | untruthful
  /-- Close: a worker holding the job at this attempt may still send the
  request. -/
  | stillClaimed
  /-- Prune: the request may still land. -/
  | stillFlying
  /-- Prune: the receipt's job is unfinished. -/
  | jobActive
  /-- Reap: no object has this hash. -/
  | notCatalogued
  /-- Reap: the object is active, or its tombstone retention has not
  passed. -/
  | notReapable
  /-- Reap: the narinfo, or an archive no other object shares, is not
  confirmed missing on every placement. -/
  | stillPresent
  /-- Reap: an active object refers to this one. -/
  | liveReference
  /-- Ticket begin: the narinfo of a store path this narinfo refers to is not
  on the placement. -/
  | referenceMissing
  /-- Write-off: no leak record names the location, or a deletion job for it
  is still unfinished. -/
  | notLeaked
  /-- Write-off: the location still holds an object. -/
  | stillStored
  /-- Plan: the candidates are not listed referrers first. -/
  | candidateOrder
  /-- Plan: a listed archive is not a recorded orphan, or its grace has not
  passed by this clock. -/
  | orphanIneligible
  deriving DecidableEq, Repr

/-- The reason a refused step on the deletion jobs is refused. -/
def jobReason (pol : Policy) (tm : Timing) (s : State) : JobEvent → Refusal
  | .submit _ _ _ => .notSubmittable
  | .claim id worker now =>
    if ¬ Hub.Job.Allowed tm.job s.jobs (.claim id worker now) then
      .job (Hub.Job.reason tm.job s.jobs (.claim id worker now))
    else if pol.scanExcludesDeletion && s.inventory.building.isSome then .inventoryBuilding
    else .narinfoPresent
  | .complete id claim result now =>
    if ¬ Hub.Job.Allowed tm.job s.jobs (.complete id claim result now) then
      .job (Hub.Job.reason tm.job s.jobs (.complete id claim result now))
    else match s.jobs.find id with
      | some j =>
        match findReceipt s.receipts id j.attempt with
        | some r => if r.response.isNone then .noResponse else .responseNotSuccess
        | none => .noSuchReceipt
      | none => .noSuchJob
  | .fail id claim now =>
    if ¬ Hub.Job.Allowed tm.job s.jobs (.fail id claim now) then
      .job (Hub.Job.reason tm.job s.jobs (.fail id claim now))
    else match s.jobs.find id with
      | some j =>
        match findReceipt s.receipts id j.attempt with
        | some r => if r.response.isNone then .noResponse else .responseNotFailure
        | none => .noSuchReceipt
      | none => .noSuchJob
  | .prune id now =>
    if ¬ Hub.Job.Allowed tm.job s.jobs (.prune id now) then
      .job (Hub.Job.reason tm.job s.jobs (.prune id now))
    else .receiptsRemain
  | e => .job (Hub.Job.reason tm.job s.jobs e)

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (pol : Policy) (w : World) (tm : Timing) (s : State) : Event → Refusal
  | .ticketBegin id key placement size _ =>
    if (findTicket s.tickets id).isSome then .duplicate
    else if s.tickets.any fun t => t.active && decide (t.key = key) then .keyBusy
    else if w.quota < s.reserved + s.used + s.held + size then .quotaExceeded
    else if liveOn s.jobs.jobs key || flyingOn s.receipts key then .deletionActive
    else match key with
      | .narinfo h =>
        if (s.store ⟨placement, .nar (w.narOf h)⟩).isNone then .narMissing
        else if (needs w h).any fun d => (s.store ⟨placement, d⟩).isNone then .referenceMissing
        else .deletionActive
      | .nar _ => .deletionActive
  | .upload id _ =>
    match findTicket s.tickets id with
    | some _ => .ticketNotActive
    | none => .noSuchTicket
  | .ticketComplete id _ =>
    match findTicket s.tickets id with
    | some t => if t.active then .notWritten else .ticketNotActive
    | none => .noSuchTicket
  | .ticketRecover id _ =>
    match findTicket s.tickets id with
    | some t => if t.active then .notExpired else .ticketNotActive
    | none => .noSuchTicket
  | .ticketAbort id _ =>
    match findTicket s.tickets id with
    | some t => if t.active then .alreadyWritten else .ticketNotActive
    | none => .noSuchTicket
  | .ticketPrune id _ =>
    match findTicket s.tickets id with
    | some _ => .ticketRetained
    | none => .noSuchTicket
  | .inventoryBegin now =>
    match s.inventory.building with
    | some b => if b.expires ≤ now then .deletionDraining else .inventoryBusy
    | none => .deletionDraining
  | .inventoryHeartbeat token _ =>
    match s.inventory.building with
    | some b => if b.attempt = token then .leaseExpired else .staleToken
    | none => .noInventory
  | .inventoryScan _ _ | .inventoryFail _ =>
    match s.inventory.building with
    | some _ => .staleToken
    | none => .noInventory
  | .inventoryPublish token now =>
    match s.inventory.building with
    | some b =>
      if b.attempt ≠ token then .staleToken
      else if b.expires ≤ now then .leaseExpired
      else if !b.complete then .scanIncomplete
      else .deletionDraining
    | none => .noInventory
  | .inventoryReap _ =>
    match s.inventory.building with
    | some _ => .leaseLive
    | none => .noInventory
  | .root e => .roots (Roots.reason s.epoch s.roots e)
  | .markBegin id _ =>
    if s.marking.any fun g => decide (g.id = id) then .duplicate
    else .neverInventoried
  | .markComplete id _ _ =>
    match s.marking.find? fun g => decide (g.id = id) with
    | some g => if pol.markFenced && decide (g.epoch ≠ s.epoch) then .staleEpoch else .markInvalid
    | none => .noSuchMark
  | .markFail _ => .noSuchMark
  | .planCreate id candidates _ now =>
    if (findPlan s.plans id).isSome then .duplicate
    else match s.mark with
      | some m =>
        if m.epoch ≠ s.epoch then .staleEpoch
        else if !m.clean then .markUnclean
        else if !(candidates.all fun c => c.eligible s.objects m.marks) then .candidateIneligible
        else if !(candidates.all fun c => c.aged tm.unreferencedGrace now) then .graceNotElapsed
        else if !closedAbove w s.objects (candidates.map (·.hash)) then .referrerLive
        else if !referrersFirst w (candidates.map (·.hash)) then .candidateOrder
        else .orphanIneligible
      | none => .noMark
  | .acknowledge plan now =>
    match findPlan s.plans plan, s.mark with
    | none, _ => .noSuchPlan
    | some _, none => .noMark
    | some p, some m =>
      if p.applied then .planApplied
      else if p.expires ≤ now then .planExpired
      else if p.epoch ≠ s.epoch then .staleEpoch
      else if s.destructive then .alreadyEnabled
      else if m.id ≠ p.mark then .markSuperseded
      else if m.epoch ≠ s.epoch then .staleEpoch
      else .markUnclean
  | .gcApply plan now =>
    match findPlan s.plans plan, s.mark with
    | none, _ => .noSuchPlan
    | some _, none => .noMark
    | some p, some m =>
      if !s.destructive then .destructionDisabled
      else if p.applied then .planApplied
      else if p.expires ≤ now then .planExpired
      else if p.epoch ≠ s.epoch then .staleEpoch
      else if m.id ≠ p.mark then .markSuperseded
      else if m.epoch ≠ s.epoch then .staleEpoch
      else if !m.clean then .markUnclean
      else if s.claims.any fun c => decide (c.epoch = s.epoch) then .epochClaimed
      else if pol.scanExcludesDeletion && s.inventory.building.isSome then .inventoryBuilding
      else if !Roots.allFresh s.roots then .rootsStale
      else if s.inventory.generation = 0 then .neverInventoried
      else .candidateIneligible
  | .planPrune id now =>
    match findPlan s.plans id with
    | some p => if now < p.expires + tm.planRetention then .planRetained else .planClaimed
    | none => .noSuchPlan
  | .claimPrune epoch =>
    if s.claims.any fun c => decide (c.epoch = epoch) then .claimHasJobs else .noSuchClaim
  | .job e => jobReason pol tm s e
  | .land id attempt =>
    match findReceipt s.receipts id attempt with
    | some _ => .notFlying
    | none => .noSuchReceipt
  | .respond id claim _ =>
    match s.jobs.find id with
    | some j =>
      if !Hub.Job.owned claim j then .notOwner
      else match findReceipt s.receipts id j.attempt with
        | some r => if r.response.isSome then .alreadyAnswered else .untruthful
        | none => .noSuchReceipt
    | none => .noSuchJob
  | .close id attempt =>
    match findReceipt s.receipts id attempt with
    | some r => if r.flying then .stillClaimed else .notFlying
    | none => .noSuchReceipt
  | .receiptPrune id attempt =>
    match findReceipt s.receipts id attempt with
    | some r => if r.flying then .stillFlying else .jobActive
    | none => .noSuchReceipt
  | .reap hash now =>
    if !catalogued s.objects hash then .notCatalogued
    else if !(s.objects.all fun o =>
        !decide (o.hash = hash) ||
          match o.tombstoned with
          | some at_ => decide (at_ + tm.tombstoneRetention ≤ now)
          | none => false) then .notReapable
    else if !(Placement.all.all fun p => decide (s.presence ⟨p, .narinfo hash⟩ = .missing)) then
      .stillPresent
    else if holdsOn w s.tickets (.narinfo hash) then .ticketsHold
    else if liveOn s.jobs.jobs (.narinfo hash) || flyingOn s.receipts (.narinfo hash) then
      .deletionDraining
    else if s.objects.any fun o => o.active && decide (hash ∈ w.refsOf o.hash) then .liveReference
    else .stillPresent
  | .writeOff loc =>
    if !leakedAt s.leaks loc then .notLeaked
    else if s.jobs.jobs.any fun j => DelJob.live j && decide (j.id.loc = loc) then .notLeaked
    else if (s.store loc).isSome then .stillStored
    else .keyBusy
  | .hold _ => .quotaExceeded
  | .unhold _ => .notHeld

/-! ## Deciding and replaying -/

/-- Decides whether a step is allowed, and says why not. -/
def check (pol : Policy) (w : World) (tm : Timing) (s : State) (e : Event) :
    Except Refusal Unit :=
  if allowed pol w tm s e then .ok () else .error (reason pol w tm s e)

variable {pol : Policy} {w : World} {tm : Timing}

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State} {e : Event} (accepted : check pol w tm s e = .ok ()) :
    allowed pol w tm s e = true := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {s : State} {e : Event} (ok : allowed pol w tm s e = true) :
    check pol w tm s e = .ok () := by
  simp [check, ok]

/-- Replays steps from a state, stopping at the first refusal with its
position and reason. -/
def replayFrom (pol : Policy) (w : World) (tm : Timing) (index : Nat) (s : State) :
    List Event → Except (Nat × Refusal) State
  | [] => .ok s
  | e :: rest =>
    match check pol w tm s e with
    | .ok () => replayFrom pol w tm (index + 1) (apply pol w tm s e) rest
    | .error why => .error (index, why)

/-- Replays steps from a state, stopping at the first refusal. -/
def replay (pol : Policy) (w : World) (tm : Timing) (s : State) (events : List Event) :
    Except (Nat × Refusal) State :=
  replayFrom pol w tm 0 s events

/-- Replays steps from a state, recording for each whether it was accepted. A
refused step changes nothing and the replay continues. -/
def trace (pol : Policy) (w : World) (tm : Timing) (s : State) :
    List Event → List (Except Refusal Unit) × State
  | [] => ([], s)
  | e :: rest =>
    match check pol w tm s e with
    | .ok () =>
      (.ok () :: (trace pol w tm (apply pol w tm s e) rest).1,
        (trace pol w tm (apply pol w tm s e) rest).2)
    | .error why => (.error why :: (trace pol w tm s rest).1, (trace pol w tm s rest).2)

/-- A replay that finishes took only steps of the protocol. -/
theorem replayFrom_reaches :
    ∀ (events : List Event) (index : Nat) (s t : State),
      replayFrom pol w tm index s events = .ok t → Star (StepUnder pol w tm) s t
  | [], _, s, t, done => by
    simp only [replayFrom, Except.ok.injEq] at done
    exact done ▸ .refl s
  | e :: rest, index, s, t, done => by
    simp only [replayFrom] at done
    split at done
    · next accepted =>
      exact Star.head ⟨e, check_sound accepted, rfl⟩ (replayFrom_reaches rest _ _ t done)
    · cases done

/-- A replay that finishes took only steps of the protocol. -/
theorem replay_reaches {events : List Event} {s t : State}
    (done : replay pol w tm s events = .ok t) : Star (StepUnder pol w tm) s t :=
  replayFrom_reaches events 0 s t done

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches :
    ∀ (events : List Event) (s : State),
      Star (StepUnder pol w tm) s (trace pol w tm s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches rest _)
    · exact trace_reaches rest s

/-! ## What backs each guard -/

open Hub.Sql in
/-- Every guard that reads something other than the row its own statement
writes, with what holds it true until commit. `cache_gc_state` is the
collection-state row every listed transaction locks first. -/
def guards : List GuardDecl :=
  [ { transition := "ticketBegin", guard := "no ticket with this identity",
      backing := .uniqueKey, row := "cache_write_tickets.ticket_id" },
    { transition := "ticketBegin", guard := "no other active ticket on the key",
      backing := .uniqueKey, row := "cache_write_tickets(cache_id, object_key, active_cache_slot)" },
    { transition := "ticketBegin", guard := "the reservation fits the quota",
      backing := .compareAndSwap, row := "org_usage.used_bytes" },
    { transition := "ticketBegin",
      guard := "no unfinished deletion job or flying request on the key or its NAR",
      backing := .sharedGuardRow, row := "cache_gc_state (locked first)" },
    { transition := "ticketBegin", guard := "the NAR is on the placement",
      backing := .stableFact,
      row := "observed after the ticket row exists; no NAR deletion can start while it holds" },
    { transition := "ticketComplete", guard := "the upload was observed",
      backing := .stableFact, row := "the key is fenced by this ticket" },
    { transition := "inventoryBegin", guard := "no live building attempt",
      backing := .uniqueKey, row := "cache_inventory_generations(cache_id, generation)" },
    { transition := "inventoryBegin", guard := "no unfinished deletion job or flying request",
      backing := .sharedGuardRow, row := "cache_gc_state (locked first)" },
    { transition := "inventoryPublish", guard := "the token is the building attempt's",
      backing := .compareAndSwap, row := "cache_inventory_generations.owner_token" },
    { transition := "ticketBegin", guard := "the narinfo of every referenced store path is on the placement and not being deleted",
      backing := .sharedGuardRow, row := "cache_gc_state (locked first)" },
    { transition := "hold", guard := "reserved, committed, and held bytes with these fit the quota",
      backing := .compareAndSwap, row := "org_usage.used_bytes" },
    { transition := "unhold", guard := "at least these bytes are held",
      backing := .compareAndSwap, row := "org_usage.held_bytes" },
    { transition := "writeOff", guard := "a leak record names the location and no deletion job for it is unfinished",
      backing := .lockedRow, row := "the leak record (deleted by this transaction) and object_deletion_jobs" },
    { transition := "writeOff", guard := "the location was observed empty and no ticket is active on the key",
      backing := .stableFact,
      row := "nothing writes the key without an active ticket; cache_gc_state is locked first, so none begins" },
    { transition := "planCreate", guard := "every listed archive is a recorded orphan past its grace",
      backing := .sharedGuardRow, row := "cache_gc_state (locked first; publication rewrites the orphan table under it)" },
    { transition := "inventoryPublish", guard := "a leak record is settled by what the scan observed",
      backing := .lockedRow, row := "the leak records (deleted by this transaction)" },
    { transition := "job.fail, job.lapse, job.cascade, job.abandon", guard := "the leak record is written with the row that goes dead",
      backing := .compareAndSwap, row := "object_deletion_jobs.state (same statement batch)" },
    { transition := "job.fail, job.lapse, job.cascade, job.abandon", guard := "the location has at most one open leak record",
      backing := .uniqueKey, row := "the leak records, unique on (cache, placement, key); the death upserts" },
    { transition := "inventoryPublish", guard := "no unfinished deletion job or flying request",
      backing := .sharedGuardRow, row := "cache_gc_state (locked first)" },
    { transition := "inventoryPublish", guard := "every placement scan is complete",
      backing := .lockedRow, row := "cache_inventory_placement_scans (fenced by the owner token)" },
    { transition := "root", guard := "the epoch is the one read",
      backing := .compareAndSwap, row := "cache_gc_state.epoch" },
    { transition := "root.refreshPublish", guard := "the registry index is the one captured",
      backing := .sharedGuardRow,
      row := "cache_gc_state.epoch (an index advance advances it in the same transaction)" },
    { transition := "markBegin", guard := "the recorded roots are the active roots",
      backing := .sharedGuardRow, row := "cache_gc_state.epoch (every root change advances it)" },
    { transition := "markComplete", guard := "the epoch is the one begin recorded",
      backing := .lockedRow, row := "cache_gc_state (locked first)" },
    { transition := "markComplete", guard := "the marked set is valid for the catalog",
      backing := .sharedGuardRow, row := "cache_gc_state.epoch (every catalog change advances it)" },
    { transition := "planCreate", guard := "the head mark is clean and current",
      backing := .lockedRow, row := "cache_gc_state (locked first)" },
    { transition := "planCreate", guard := "every candidate is eligible",
      backing := .sharedGuardRow, row := "cache_gc_state.epoch" },
    { transition := "acknowledge", guard := "the epoch is the plan's and destruction is off",
      backing := .compareAndSwap, row := "cache_gc_state.epoch, destructive_enabled" },
    { transition := "gcApply", guard := "no claim exists for the epoch",
      backing := .uniqueKey, row := "cache_gc_apply_claims(cache_id, expected_epoch)" },
    { transition := "gcApply", guard := "the epoch is the plan's and the mark's",
      backing := .compareAndSwap, row := "cache_gc_state.epoch (first statement)" },
    { transition := "gcApply", guard := "the plan is unapplied and unexpired",
      backing := .compareAndSwap, row := "cache_gc_plans.applied_at" },
    { transition := "gcApply", guard := "no holding ticket guards a key of a job the apply creates, or of a candidate it tombstones",
      backing := .sharedGuardRow, row := "cache_gc_state (locked first)" },
    { transition := "gcApply", guard := "every store path needing a new job's key is tombstoned, its narinfo gone or under an unfinished job",
      backing := .sharedGuardRow, row := "cache_gc_state (locked first)" },
    { transition := "gcApply", guard := "no inventory is building",
      backing := .sharedGuardRow, row := "cache_gc_state (locked first)" },
    { transition := "gcApply", guard := "every live subscription is fresh",
      backing := .sharedGuardRow, row := "cache_gc_state.epoch" },
    { transition := "gcApply", guard := "no active object outside the applied set refers to a member of it",
      backing := .sharedGuardRow, row := "cache_gc_state.epoch" },
    { transition := "gcApply", guard := "every candidate is still eligible and unmarked",
      backing := .sharedGuardRow, row := "cache_gc_state.epoch" },
    { transition := "job.claim", guard := "no inventory is building",
      backing := .sharedGuardRow, row := "cache_gc_state (locked first)" },
    { transition := "job.claim", guard := "every sharing narinfo is confirmed missing",
      backing := .sharedGuardRow, row := "cache_gc_state (locked first)" },
    { transition := "job.release", guard := "every prerequisite succeeded",
      backing := .stableFact, row := "a terminal job phase never changes" },
    { transition := "job.complete", guard := "the recorded answer confirms deletion",
      backing := .lockedRow, row := "object_deletion_attempts (written under the claim)" },
    { transition := "close", guard := "no worker holds the job at this attempt",
      backing := .lockedRow, row := "object_deletion_jobs (locked in the same transaction)" },
    { transition := "reap", guard := "no ticket, job, or request on the narinfo key",
      backing := .sharedGuardRow, row := "cache_gc_state.epoch" },
    { transition := "reap", guard := "no active object refers to it; presence is missing",
      backing := .sharedGuardRow, row := "cache_gc_state.epoch" },
    { transition := "planPrune", guard := "no claim refers to the plan",
      backing := .uniqueKey, row := "foreign key cache_gc_apply_claims.plan_id" },
    { transition := "claimPrune", guard := "no deletion job of the epoch remains",
      backing := .uniqueKey, row := "foreign key from the job's operation to the claim" } ]

omit [Placements] in
/-- Every listed guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

end Hub.Cache
