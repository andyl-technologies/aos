import Hub.Cache.Roots
import Hub.Cache.Inventory
import Hub.Cache.Plan
import Hub.Cache.Deletion
import Hub.Job.Counterexample

/-!
# The cache pipeline: state and steps

One binary cache, from upload to physical deletion, as one protocol:
uploaders with write tickets, inventory scanners, root changes, markers,
planners, appliers, deletion workers, the reaper, the object store, and the
clocks each of them reads. Every actor's every step is an `Event`, so a
theorem about `Step` holds for every interleaving. A crash is not an event
the database sees: a process that dies loses what it held in memory, and
everything it held durably (a ticket, a lease, a claim) is recovered by
another actor's ordinary step.

A database transaction is one event. That is only sound when every guard of
the transaction is backed; `Hub.Cache.Check` lists what backs each one.

## The pipeline in one page

1. **Upload.** `ticketBegin` journals a write and reserves quota; `upload`
   is the bytes arriving at the placement; `ticketComplete` (the object was
   observed) or `ticketRecover` (the ticket expired with the outcome
   unknown) leaves the ticket *uncovered*; `ticketAbort` is the confirmed
   case that nothing was written. Publishing a store path is two tickets,
   NAR first: the narinfo ticket is admitted only once the NAR is on the
   placement together with the narinfo of every other store path it refers
   to, and none of those is being deleted. A completed write
   charges its location against the quota in `ledger`.
2. **Inventory.** `inventoryBegin`, `inventoryScan` of every placement, and
   `inventoryPublish` rebuild the catalog and the presence rows from what is
   stored, and cover the tickets that completed before the scan began.
   Publication does not wait for uploads: active tickets, and tickets
   completed during the scan, carry over to the next generation. The same
   transaction rewrites the orphan table, the stored archives no catalogued
   narinfo names, and settles the leak records it has an observation for.
3. **Roots.** `root` wraps every step of `Hub.Cache.Roots`.
4. **Mark.** `markBegin` records the epoch, a cutoff, and the roots active
   at it; `markComplete` installs a validated marked set as the head, only
   if the epoch has not moved.
5. **Plan.** `planCreate` records candidates the clean head mark leaves
   unmarked and whose unreferenced grace has passed, closed from above (no
   active object outside the plan refers to a candidate) and listed
   referrers first; and orphan archives recorded longer ago than the orphan
   grace.
6. **Acknowledge.** A cache starts with destruction disabled.
   `acknowledge` names one current, unapplied plan, enables destruction, and
   advances the epoch, which makes that plan stale: the first acknowledged
   sweep deletes nothing.
7. **Apply.** `gcApply` is one transaction: it re-checks everything, inserts
   the unique claim for the epoch, tombstones the candidates no upload is
   holding (`applied`; the rest are recorded as skipped), creates the
   deletion jobs in order (`applyJobs`: each narinfo blocked on the narinfo
   jobs of the store paths that refer to it, each archive on the narinfo
   jobs of the store paths that share it), marks their locations `deleting`,
   and advances the epoch.
8. **Delete.** `job` wraps every step of `Hub.Job` on the deletion jobs;
   `land` is a delete request arriving at the placement; `respond` records
   the placement's answer; `close` settles a request that can no longer
   land. Recording a confirmed deletion returns the location's charge. A
   step that records a job dead writes the leak record of its location,
   replacing an open one;
   `writeOff` is an operator settling one, having found the location
   empty.
   `hold` counts bytes against the quota for a provider resource whose
   abort could not be confirmed, such as the parts of a multipart upload
   that was given up; `unhold` returns them once the resource is observed
   gone. Held bytes are part of every admission's quota check.
9. **Reap and prune.** `reap` removes a tombstone; `ticketPrune`,
   `receiptPrune`, the job table's own prune, `claimPrune`, and `planPrune`
   remove finished rows, children before parents.

## The exclusions, and why each exists

**Tickets against collection.** `gcApply` tombstones no candidate, and
creates no job for a key, that a holding ticket (active or uncovered)
guards; a candidate left out takes everything it refers to out of the apply
with it, so the apply strands no reference. The apply itself is never
refused for a ticket, so uploads cannot starve collection. `ticketBegin` is
refused on a key that has an unfinished deletion job or a delete request
that may still land, and, for a narinfo, on a key whose NAR has one. Each of
the two transactions checks for the other's rows, which is the shape that suffers write skew under
statement-snapshot isolation (`Hub.Sql.WriteSkew.writeSkew_reached`). The
specification takes the **lock-first** repair
(`Hub.Sql.WriteSkew.lockFirst_exclusive`): both transactions lock the
cache's collection-state row in their first statement, before any statement
that reads the other's table. Ticket begin does not advance the epoch, so
beginning an upload that is later aborted invalidates no reviewed plan, and
concurrent uploads do not contend on a counter. Completion does advance it.

**Scanning against deletion.** A scan's observation of a location is stale
the moment a deletion lands there. In the current code a collection can
apply and finish entirely inside one scan, after which publication, seeing
no active job, reactivates the tombstoned object from its stale "present"
observation and records presence for bytes that are gone
(`Hub.Cache.Counterexample.stale_scan_resurrects`). The specification makes
the two phases exclude each other on the same collection-state row:

* `inventoryBegin` is refused while any deletion job is unfinished or any
  delete request may still land;
* `gcApply` and the claim of a deletion job are refused while an inventory
  is building.

So no deletion lands during a scan, and a scan's observation of a key can
only be staled by an upload, which leaves a ticket the publication does not
cover. Neither side starves: a building inventory ends by publication,
failure, or lease expiry (`Hub.Cache.building_can_end`), and the
deletion phase ends because every job reaches a terminal state and every
request is settled (`Hub.Cache.deletion_can_drain`).

**Dependencies against referrers.** A key is removed from a placement only
when no narinfo on that placement needs it: an archive after every narinfo
that names it, a narinfo after every narinfo that refers to it. At apply, a
job is created only if every catalogued store path needing the key is
tombstoned and its narinfo there is recorded missing or has an unfinished
job, which becomes a prerequisite of the new job; at claim, the job is
refused unless every such narinfo's presence on that placement is `missing`.
A narinfo deletion that is given up leaves its presence row `deleting`, and
every job that waited for it is recorded dead by the scheduler, with a leak
record, so nothing that depended on it is deleted and nothing waits for it
for ever (`Hub.Cache.deletion_can_drain`).

## Assumptions

* The Hub is the only writer of the cache's keys: bytes arrive only through
  `upload`, which requires an active ticket.
* An upload capability stops working at the provider before its ticket may
  be recovered: `upload` requires the ticket to be active, and
  `capability_dead_before_recovery` derives that from the constants and the
  clock-skew bound.
* A delete request lands only while its receipt is `flying`; see
  `Receipt.flying` for how the Hub establishes that one no longer can.
* A placement gives every upload a new upload version and compares it on
  conditional delete (`Hub.Store`).

## Weakened rules

`Policy` switches individual rules off. `Policy.strict` is the
specification; every theorem outside `Hub.Cache.Counterexample` is about
it. The other policies are the current code's behavior, or the obvious
shortcut, and exist so that a counterexample can exhibit what each rule
prevents.

## Theorems

None. This file states the protocol. `Hub.Cache.Check` decides its steps,
`Hub.Cache.Invariant` and `Hub.Cache.Safety` say what holds in every
reachable state, `Hub.Cache.Accounting` covers races, failures, and counters,
`Hub.Cache.Drain`, `Hub.Cache.Liveness`, and `Hub.Cache.Reclaim` the exits,
`Hub.Cache.Leak` what the quota charges stand for, and
`Hub.Cache.Counterexample` what each rule is for.
-/

namespace Hub.Cache

variable [Placements]

/-! ## State -/

/-- One location's committed bytes. -/
structure Charge where
  /-- The location charged. -/
  loc : Loc
  /-- The bytes charged for it. -/
  size : Nat
  deriving DecidableEq, Repr

/-- The bytes a ledger charges in all. -/
def charged (ledger : List Charge) : Nat :=
  (ledger.map (·.size)).sum

/-- The bytes a ledger charges for one location. -/
def chargeAt (ledger : List Charge) (loc : Loc) : Nat :=
  charged (ledger.filter fun c => decide (c.loc = loc))

/-- The ledger with a location's charge removed. -/
def discharge (ledger : List Charge) (loc : Loc) : List Charge :=
  ledger.filter fun c => !decide (c.loc = loc)

/-- The ledger with the charges of several locations removed. -/
def dischargeAll (ledger : List Charge) (locs : List Loc) : List Charge :=
  ledger.filter fun c => !decide (c.loc ∈ locs)

/-- The ledger with a location's charge replaced. -/
def recharge (ledger : List Charge) (loc : Loc) (size : Nat) : List Charge :=
  discharge ledger loc ++ [⟨loc, size⟩]

/-- Everything durable about one cache, and the bytes at its placements. -/
structure State where
  /-- The collection epoch: `cache_gc_state.epoch`. -/
  epoch : Nat
  /-- Whether destructive collection is enabled:
  `cache_gc_state.destructive_enabled`. -/
  destructive : Bool
  /-- The catalog: `cache_objects`. -/
  objects : List Obj
  /-- The presence rows: `object_placements`. -/
  presence : Loc → Pres
  /-- What is stored at the placements. -/
  store : Store
  /-- The upload version the next upload receives. -/
  nextUpload : Nat
  /-- The write tickets: `cache_write_tickets`. -/
  tickets : List Ticket
  /-- The quota bytes reserved by active tickets. -/
  reserved : Nat
  /-- The quota bytes committed by completed writes. -/
  used : Nat
  /-- The bytes of provider uploads whose abort could not be confirmed;
  counted against the quota until settled. -/
  held : Nat
  /-- The inventory row and staging area. -/
  inventory : Inventory
  /-- The root tables. -/
  roots : Roots.State
  /-- The mark generations being built. -/
  marking : List MarkGen
  /-- The head mark generation. -/
  mark : Option Mark
  /-- The plans: `cache_gc_plans`. -/
  plans : List Plan
  /-- The apply claims: `cache_gc_apply_claims`. -/
  claims : List Claim
  /-- The deletion jobs: `object_deletion_jobs`. -/
  jobs : Jobs
  /-- The delete request receipts: `object_deletion_attempts`. -/
  receipts : List Receipt
  /-- What each location is charged against the quota. `used` is its
  total. -/
  ledger : List Charge
  /-- The stored archives no catalogued narinfo names, as the last
  inventory recorded them. -/
  orphans : List Orphan
  /-- The deletions that were given up and not yet settled. -/
  leaks : List Leak

/-- An empty cache. -/
def State.initial : State :=
  { epoch := 0, destructive := false, objects := [], presence := fun _ => .missing,
    store := fun _ => none, nextUpload := 0, tickets := [], reserved := 0, used := 0,
    held := 0,
    inventory := Inventory.initial, roots := Roots.State.initial, marking := [], mark := none,
    plans := [], claims := [], jobs := ⟨[]⟩, receipts := [], ledger := [], orphans := [],
    leaks := [] }

/-- Which rules are in force. -/
structure Policy where
  /-- Apply sees write tickets. Off models the write skew: apply's check
  that no ticket holds was read before a ticket began. -/
  applyFencesTickets : Bool
  /-- Deletion compares the upload version. Off compares tag and size only. -/
  exactIdentity : Bool
  /-- Mark completion compares the epoch its roots were read at. Off models
  marking against a live root query. -/
  markFenced : Bool
  /-- Only covered and aborted tickets are prunable. Off prunes any ticket
  that left `active`. -/
  pruneCoveredOnly : Bool
  /-- Scanning and deletion exclude each other. -/
  scanExcludesDeletion : Bool
  /-- A NAR job runs only after every narinfo job it needs succeeded and
  every sharing narinfo is confirmed missing. Off accepts a prerequisite
  that is merely terminal. -/
  strictDependency : Bool
  deriving DecidableEq, Repr

/-- The specification: every rule in force. -/
def Policy.strict : Policy := ⟨true, true, true, true, true, true⟩

/-! ## Steps -/

/-- One step of one actor. Clock readings are the actor's own. -/
inductive Event where
  /-- An uploader is admitted to write a key at a placement. -/
  | ticketBegin (id : Nat) (key : Key) (placement : Placement) (size now : Nat)
  /-- Bytes with this tag arrive at the placement under a ticket. -/
  | upload (id etag : Nat)
  /-- The Hub observed the uploaded object and completes the ticket. -/
  | ticketComplete (id now : Nat)
  /-- Recovery completes an expired ticket whose outcome is unknown. -/
  | ticketRecover (id now : Nat)
  /-- The Hub confirmed nothing was written and aborts the ticket. -/
  | ticketAbort (id now : Nat)
  /-- A finished ticket is deleted after its retention. -/
  | ticketPrune (id now : Nat)
  /-- A scanner begins an inventory attempt, taking over an expired one. -/
  | inventoryBegin (now : Nat)
  /-- The scanner extends its lease, naming its token. -/
  | inventoryHeartbeat (token now : Nat)
  /-- The scanner records what one placement holds. -/
  | inventoryScan (token : Nat) (placement : Placement)
  /-- The scanner publishes the generation. -/
  | inventoryPublish (token now : Nat)
  /-- The scanner gives the attempt up. -/
  | inventoryFail (token : Nat)
  /-- Any replica discards an attempt whose lease has expired by its clock. -/
  | inventoryReap (now : Nat)
  /-- A step on the root tables. -/
  | root (e : Roots.Event)
  /-- A marker begins a generation at its clock reading. -/
  | markBegin (id now : Nat)
  /-- The marker completes the generation with a marked set and errors. -/
  | markComplete (id : Nat) (marks errors : List Hash)
  /-- A building generation is discarded. -/
  | markFail (id : Nat)
  /-- A planner records a plan over the head mark: the objects to
  tombstone, referrers first, and the orphan archives to delete. -/
  | planCreate (id : Nat) (candidates : List Candidate) (orphans : List NarId) (now : Nat)
  /-- An operator acknowledges the first sweep, naming a current plan. -/
  | acknowledge (plan now : Nat)
  /-- An applier applies a plan. -/
  | gcApply (plan now : Nat)
  /-- An old plan with no claim is deleted. -/
  | planPrune (id now : Nat)
  /-- A claim whose jobs are all pruned is deleted. -/
  | claimPrune (epoch : Nat)
  /-- A step of a worker, the scheduler, or an operator on the deletion
  jobs. -/
  | job (e : JobEvent)
  /-- A delete request arrives at its placement. -/
  | land (id : JobId) (attempt : Nat)
  /-- The job's owner records the placement's answer. -/
  | respond (id : JobId) (claim : Nat) (answer : Outcome)
  /-- A request that can no longer land is closed. -/
  | close (id : JobId) (attempt : Nat)
  /-- A closed receipt of a finished job is deleted. -/
  | receiptPrune (id : JobId) (attempt : Nat)
  /-- The reaper removes a tombstone. -/
  | reap (hash : Hash) (now : Nat)
  /-- An operator settles a deletion that was given up, having found the
  location empty: the leak record is consumed and the location's charge
  returned. A location that still holds an object is refused; its bytes stay
  charged and the next inventory puts them back in the catalog to be
  collected again. -/
  | writeOff (loc : Loc)
  /-- Bytes of a provider upload whose abort could not be confirmed are
  counted against the quota. -/
  | hold (bytes : Nat)
  /-- Held bytes are returned: the provider upload was observed gone. -/
  | unhold (bytes : Nat)

/-! ## Guards -/

/-- Whether an answer is one the placement could give right now. -/
def truthful (exact : Bool) (found : Option Identity) (expect : Identity) : Outcome → Bool
  | .deleted => found.isNone
  | .notFound => found.isNone
  | .preconditionFailed =>
    match found with
    | some i => !expect.accepts exact i
    | none => false
  | .backendError => true

/-- Whether every catalogued store path sharing a NAR job's archive has its
narinfo confirmed missing on the job's placement. True of any narinfo job. -/
def narinfoGone (w : World) (objects : List Obj) (presence : Loc → Pres) (id : JobId) : Bool :=
  objects.all fun o =>
    !decide (id.loc.key ∈ needs w o.hash) ||
      decide (presence ⟨id.loc.placement, .narinfo o.hash⟩ = .missing)

/-- The guard of a step on the deletion jobs: `Hub.Job`'s own guard, plus
what the cache adds. -/
def jobAllowed (pol : Policy) (w : World) (tm : Timing) (s : State) : JobEvent → Bool
  | .submit _ _ _ => false
  | .claim id worker now =>
    (match s.jobs.find id with
      | some j => Hub.Job.claimable tm.job now j
      | none => false) &&
      decide (Hub.Job.Allowed tm.job s.jobs (.claim id worker now)) &&
      (!pol.scanExcludesDeletion || s.inventory.building.isNone) &&
      (!pol.strictDependency || narinfoGone w s.objects s.presence id)
  | .complete id claim result now =>
    decide (Hub.Job.Allowed tm.job s.jobs (.complete id claim result now)) &&
      match s.jobs.find id with
      | some j =>
        Hub.Job.owned claim j && result.gone &&
          match findReceipt s.receipts id j.attempt with
          | some r => decide (r.response = some result)
          | none => false
      | none => false
  | .fail id claim now =>
    decide (Hub.Job.Allowed tm.job s.jobs (.fail id claim now)) &&
      match s.jobs.find id with
      | some j =>
        Hub.Job.owned claim j &&
          match findReceipt s.receipts id j.attempt with
          | some r =>
            match r.response with
            | some answer => !answer.gone
            | none => false
          | none => false
      | none => false
  | .release id =>
    if pol.strictDependency then decide (Hub.Job.Allowed tm.job s.jobs (.release id))
    else decide (Hub.Job.Has s.jobs id (Hub.Job.laxReleasable s.jobs.jobs))
  | .prune id now =>
    decide (Hub.Job.Allowed tm.job s.jobs (.prune id now)) &&
      !(s.receipts.any fun r => decide (r.job = id))
  | e => decide (Hub.Job.Allowed tm.job s.jobs e)

/-- The store paths applying a plan tombstones: its candidates, in order,
less every candidate with an upload in progress on its narinfo or its
archive, and less everything such a candidate refers to. -/
def applied (pol : Policy) (w : World) (s : State) (p : Plan) : List Hash :=
  applicable w s.objects
    (fun h => pol.applyFencesTickets &&
      (holdsOn w s.tickets (.narinfo h) || holdsOn w s.tickets (.nar (w.narOf h))))
    [] (p.candidates.map (·.hash))

/-- The keys an apply creates deletion jobs for, in order: the narinfo of
each store path it tombstones, referrers first; then the archive of every
tombstoned object, and each listed orphan archive. -/
def applyKeys (w : World) (objects : List Obj) (hashes : List Hash) (orphans : List NarId) :
    List Key :=
  hashes.map .narinfo ++
    (((objects.filter fun o => !o.active).map fun o => w.narOf o.hash) ++ orphans).eraseDups.map
      .nar

/-- The deletion jobs applying a plan creates: for each key of `applyKeys`
and each placement the inventory saw holding it, a job, if no upload holds
the key and the key is clear there. Archives of earlier tombstones are tried
again by every apply, so an archive whose narinfo deletions finished late,
or whose own deletion was given up, is still collected. -/
def applyJobs (pol : Policy) (w : World) (s : State) (p : Plan) (now : Nat) : List DelJob :=
  keyJobs w (s.objects.map (tombstone (applied pol w s p) now)) s.presence s.epoch
    pol.strictDependency (fun k => pol.applyFencesTickets && holdsOn w s.tickets k) s.jobs.jobs
    (applyKeys w (s.objects.map (tombstone (applied pol w s p) now)) (applied pol w s p)
      (p.orphans.filter fun n => isOrphan s.orphans n))

/-- The locations of the leak records a publication settles as gone: no
ticket may have changed the key since, and the scan found nothing there. -/
def settledEmpty (staged : Store) (tickets : List Ticket) (leaks : List Leak) : List Loc :=
  (leaks.filter fun x => !dirtyOn tickets x.job.loc.key && (staged x.job.loc).isNone).map
    (·.job.loc)

/-- Whether a step may happen. Each conjunct is one guard of the step's
transaction; `Hub.Cache.Check.guards` says what backs it. -/
def allowed (pol : Policy) (w : World) (tm : Timing) (s : State) : Event → Bool
  | .ticketBegin id key placement size _ =>
    (findTicket s.tickets id).isNone &&
      !(s.tickets.any fun t => t.active && decide (t.key = key)) &&
      decide (s.reserved + s.used + s.held + size ≤ w.quota) &&
      !liveOn s.jobs.jobs key && !flyingOn s.receipts key &&
      match key with
      | .narinfo h =>
        (needs w h).all fun d =>
          (s.store ⟨placement, d⟩).isSome && !liveOn s.jobs.jobs d && !flyingOn s.receipts d
      | .nar _ => true
  | .upload id _ =>
    match findTicket s.tickets id with
    | some t => t.active
    | none => false
  | .ticketComplete id _ =>
    match findTicket s.tickets id with
    | some t => t.active && t.written
    | none => false
  | .ticketRecover id now =>
    match findTicket s.tickets id with
    | some t => t.active && decide (t.expires ≤ now)
    | none => false
  | .ticketAbort id _ =>
    match findTicket s.tickets id with
    | some t => t.active && !t.written
    | none => false
  | .ticketPrune id now =>
    match findTicket s.tickets id with
    | some t => t.prunable pol.pruneCoveredOnly tm.ticketRetention now
    | none => false
  | .inventoryBegin now =>
    (match s.inventory.building with
      | some b => decide (b.expires ≤ now)
      | none => true) &&
      (!pol.scanExcludesDeletion || (!anyLive s.jobs.jobs && !anyFlying s.receipts))
  | .inventoryHeartbeat token now =>
    match s.inventory.building with
    | some b => decide (b.attempt = token) && decide (now < b.expires)
    | none => false
  | .inventoryScan token _ =>
    match s.inventory.building with
    | some b => decide (b.attempt = token)
    | none => false
  | .inventoryPublish token now =>
    match s.inventory.building with
    | some b =>
      decide (b.attempt = token) && decide (now < b.expires) && b.complete &&
        !anyLive s.jobs.jobs && !anyFlying s.receipts
    | none => false
  | .inventoryFail token =>
    match s.inventory.building with
    | some b => decide (b.attempt = token)
    | none => false
  | .inventoryReap now =>
    match s.inventory.building with
    | some b => decide (b.expires ≤ now)
    | none => false
  | .root e => Roots.allowed s.epoch s.roots e
  | .markBegin id _ =>
    !(s.marking.any fun g => decide (g.id = id)) &&
      decide (0 < s.inventory.generation)
  | .markComplete id marks errors =>
    match s.marking.find? fun g => decide (g.id = id) with
    | some g =>
      (!pol.markFenced || decide (g.epoch = s.epoch)) &&
        markValid w s.objects g.roots marks errors
    | none => false
  | .markFail id => s.marking.any fun g => decide (g.id = id)
  | .planCreate id candidates orphans now =>
    (findPlan s.plans id).isNone &&
      match s.mark with
      | some m =>
        decide (m.epoch = s.epoch) && m.clean &&
          (candidates.all fun c =>
            c.eligible s.objects m.marks && c.aged tm.unreferencedGrace now) &&
          closedAbove w s.objects (candidates.map (·.hash)) &&
          referrersFirst w (candidates.map (·.hash)) &&
          orphans.all fun n =>
            s.orphans.any fun x => decide (x.nar = n) && decide (x.since + tm.orphanGrace ≤ now)
      | none => false
  | .acknowledge plan now =>
    match findPlan s.plans plan, s.mark with
    | some p, some m =>
      !p.applied && decide (now < p.expires) && decide (p.epoch = s.epoch) && !s.destructive &&
        decide (m.id = p.mark) && decide (m.epoch = s.epoch) && m.clean
    | _, _ => false
  | .gcApply plan now =>
    match findPlan s.plans plan, s.mark with
    | some p, some m =>
      s.destructive && !p.applied && decide (now < p.expires) && decide (p.epoch = s.epoch) &&
        decide (m.id = p.mark) && decide (m.epoch = s.epoch) && m.clean &&
        !(s.claims.any fun c => decide (c.epoch = s.epoch)) &&
        (!pol.scanExcludesDeletion || s.inventory.building.isNone) &&
        Roots.allFresh s.roots && decide (0 < s.inventory.generation) &&
        (p.candidates.all fun c => c.eligible s.objects m.marks)
    | _, _ => false
  | .planPrune id now =>
    match findPlan s.plans id with
    | some p =>
      decide (p.expires + tm.planRetention ≤ now) && !(s.claims.any fun c => decide (c.plan = id))
    | none => false
  | .claimPrune epoch =>
    (s.claims.any fun c => decide (c.epoch = epoch)) &&
      !(s.jobs.jobs.any fun j => decide (j.id.epoch = epoch))
  | .job e => jobAllowed pol w tm s e
  | .land id attempt =>
    match findReceipt s.receipts id attempt with
    | some r => r.flying
    | none => false
  | .respond id claim answer =>
    match s.jobs.find id with
    | some j =>
      Hub.Job.owned claim j &&
        match findReceipt s.receipts id j.attempt with
        | some r => r.response.isNone && truthful pol.exactIdentity (s.store id.loc) r.expect answer
        | none => false
    | none => false
  | .close id attempt =>
    match findReceipt s.receipts id attempt with
    | some r =>
      r.flying &&
        match s.jobs.find id with
        | some j => !(DelJob.claimed j && decide (j.attempt = attempt))
        | none => true
    | none => false
  | .receiptPrune id attempt =>
    match findReceipt s.receipts id attempt with
    | some r =>
      !r.flying &&
        match s.jobs.find id with
        | some j => j.phase.terminal
        | none => true
    | none => false
  | .reap hash now =>
    catalogued s.objects hash &&
      (s.objects.all fun o =>
        !decide (o.hash = hash) ||
          match o.tombstoned with
          | some at_ => decide (at_ + tm.tombstoneRetention ≤ now)
          | none => false) &&
      (Placement.all.all fun p => decide (s.presence ⟨p, .narinfo hash⟩ = .missing)) &&
      !holdsOn w s.tickets (.narinfo hash) &&
      !liveOn s.jobs.jobs (.narinfo hash) && !flyingOn s.receipts (.narinfo hash) &&
      !(s.objects.any fun o => o.active && decide (hash ∈ w.refsOf o.hash)) &&
      ((Placement.all.all fun p => decide (s.presence ⟨p, .nar (w.narOf hash)⟩ = .missing)) ||
        s.objects.any fun o => !decide (o.hash = hash) && decide (w.narOf o.hash = w.narOf hash))
  | .writeOff loc =>
    leakedAt s.leaks loc &&
      !(s.jobs.jobs.any fun j => DelJob.live j && decide (j.id.loc = loc)) &&
      (s.store loc).isNone &&
      !(s.tickets.any fun t => t.active && decide (t.key = loc.key))
  | .hold bytes => decide (s.reserved + s.used + s.held + bytes ≤ w.quota)
  | .unhold bytes => decide (bytes ≤ s.held)

/-! ## Effects -/

/-- What a step on the deletion jobs does to the job table. Under the
weakened dependency rule a release uses the weaker test. -/
def jobApply (pol : Policy) (tm : Timing) (jobs : Jobs) : JobEvent → Jobs
  | .release id =>
    if pol.strictDependency then Hub.Job.apply tm.job jobs (.release id)
    else jobs.update id (Hub.Job.laxRow jobs.jobs)
  | e => Hub.Job.apply tm.job jobs e

/-- The state after a ticket leaves `active` by completion or recovery: its
reservation is released and the epoch advances. If anything was written
under it, its location is charged its size in place of whatever the location
was charged before; if nothing was written, nothing is charged. -/
def settleTicket (s : State) (id : Nat) (row : Ticket → Ticket) : State :=
  match findTicket s.tickets id with
  | some t =>
    { s with
      tickets := s.tickets.map (Ticket.touch id row)
      reserved := s.reserved - t.size
      used :=
        if t.written then s.used - chargeAt s.ledger ⟨t.placement, t.key⟩ + t.size else s.used
      ledger :=
        if t.written then recharge s.ledger ⟨t.placement, t.key⟩ t.size else s.ledger
      epoch := s.epoch + 1 }
  | none => s

/-- What a step does. -/
def apply (pol : Policy) (w : World) (tm : Timing) (s : State) : Event → State
  | .ticketBegin id key placement size now =>
    { s with
      tickets := s.tickets ++
        [{ id := id, key := key, placement := placement, size := size,
           expires := now + tm.ticketLifetime, phase := .active, written := false,
           finished := none }]
      reserved := s.reserved + size }
  | .upload id etag =>
    match findTicket s.tickets id with
    | some t =>
      { s with
        store := s.store.put ⟨t.placement, t.key⟩
          { etag := etag, size := t.size, upload := s.nextUpload }
        nextUpload := s.nextUpload + 1
        tickets := s.tickets.map (Ticket.touch id Ticket.putRow)
        inventory := { s.inventory with
          building := s.inventory.building.map fun b => { b with touched := t.key :: b.touched } } }
    | none => s
  | .ticketComplete id now => settleTicket s id (Ticket.completeRow s.inventory.begun now)
  | .ticketRecover id now => settleTicket s id (Ticket.recoverRow s.inventory.begun now)
  | .ticketAbort id now =>
    match findTicket s.tickets id with
    | some t =>
      { s with tickets := s.tickets.map (Ticket.touch id (Ticket.abortRow now)),
               reserved := s.reserved - t.size }
    | none => s
  | .ticketPrune id now =>
    { s with tickets := s.tickets.filter fun t =>
        !(decide (t.id = id) && t.prunable pol.pruneCoveredOnly tm.ticketRetention now) }
  | .inventoryBegin now =>
    { s with inventory :=
        { generation := s.inventory.generation, begun := s.inventory.begun + 1,
          building := some
            { attempt := s.inventory.begun + 1, expires := now + tm.inventoryLease, scanned := [],
              staged := fun _ => none, touched := [] } } }
  | .inventoryHeartbeat _ now =>
    { s with inventory := { s.inventory with
        building := s.inventory.building.map fun b =>
          { b with expires := now + tm.inventoryLease } } }
  | .inventoryScan _ placement =>
    { s with inventory := { s.inventory with
        building := s.inventory.building.map fun b => b.scan s.store placement } }
  | .inventoryPublish _ now =>
    match s.inventory.building with
    | some b =>
      { s with
        objects := publishObjects b.staged b.attempt s.tickets s.objects
        presence := publishPresence b.staged
        tickets := publishTickets b.attempt (s.inventory.generation + 1) s.tickets
        inventory :=
          { generation := s.inventory.generation + 1, begun := s.inventory.begun,
            building := none }
        epoch :=
          if changed w s.objects (publishObjects b.staged b.attempt s.tickets s.objects)
              s.presence (publishPresence b.staged) then s.epoch + 1
          else s.epoch
        orphans :=
          publishOrphans w b.staged b.attempt now s.tickets
            (publishObjects b.staged b.attempt s.tickets s.objects) s.orphans
        leaks := s.leaks.filter fun x =>
          dirtyOn (publishTickets b.attempt (s.inventory.generation + 1) s.tickets) x.job.loc.key
        ledger :=
          dischargeAll s.ledger
            (settledEmpty b.staged
              (publishTickets b.attempt (s.inventory.generation + 1) s.tickets) s.leaks)
        used :=
          charged (dischargeAll s.ledger
            (settledEmpty b.staged
              (publishTickets b.attempt (s.inventory.generation + 1) s.tickets) s.leaks)) }
    | none => s
  | .inventoryFail _ => { s with inventory := { s.inventory with building := none } }
  | .inventoryReap _ => { s with inventory := { s.inventory with building := none } }
  | .root e =>
    { s with roots := Roots.apply tm s.epoch s.roots e,
             epoch := if Roots.bumps e then s.epoch + 1 else s.epoch }
  | .markBegin id now =>
    { s with marking := s.marking ++
        [{ id := id, epoch := s.epoch, cutoff := now, roots := Roots.activeAt s.roots now }] }
  | .markComplete id marks errors =>
    match s.marking.find? fun g => decide (g.id = id) with
    | some g =>
      { s with
        mark := some { id := id, epoch := s.epoch, cutoff := g.cutoff, marks := marks,
                       errors := errors }
        marking := s.marking.filter fun x => !decide (x.id = id)
        objects := if errors.isEmpty then s.objects.map (stamp g.cutoff marks) else s.objects }
    | none => s
  | .markFail id => { s with marking := s.marking.filter fun x => !decide (x.id = id) }
  | .planCreate id candidates orphans now =>
    match s.mark with
    | some m =>
      { s with plans := s.plans ++
          [{ id := id, epoch := s.epoch, mark := m.id, candidates := candidates,
             orphans := orphans, expires := now + tm.planTtl, applied := false, skipped := [] }] }
    | none => s
  | .acknowledge _ _ => { s with destructive := true, epoch := s.epoch + 1 }
  | .gcApply plan now =>
    match findPlan s.plans plan with
    | some p =>
      { s with
        objects := s.objects.map (tombstone (applied pol w s p) now)
        jobs := ⟨s.jobs.jobs ++ applyJobs pol w s p now⟩
        presence := markDeleting s.presence (applyJobs pol w s p now)
        plans := s.plans.map fun q =>
          if q.id = plan then
            { q with
              applied := true
              skipped := (p.candidates.map (·.hash)).filter fun h =>
                !decide (h ∈ applied pol w s p) }
          else q
        claims := s.claims ++ [{ epoch := s.epoch, plan := plan }]
        epoch := s.epoch + 1 }
    | none => s
  | .planPrune id _ => { s with plans := s.plans.filter fun p => !decide (p.id = id) }
  | .claimPrune epoch => { s with claims := s.claims.filter fun c => !decide (c.epoch = epoch) }
  | .job e =>
    match e with
    | .claim id _ _ =>
      match s.jobs.find id with
      | some j =>
        { s with jobs := jobApply pol tm s.jobs e,
                 receipts := openReceipt s.receipts id j.attempt j.payload }
      | none => s
    | .complete id _ _ _ =>
      { s with jobs := jobApply pol tm s.jobs e,
               presence := fun l => if l = id.loc then .missing else s.presence l,
               used := s.used - chargeAt s.ledger id.loc,
               ledger := discharge s.ledger id.loc }
    | _ =>
      { s with jobs := jobApply pol tm s.jobs e,
               leaks := recordLeaks s.leaks (jobLeaks tm.job s.jobs.jobs e) }
  | .land id attempt =>
    match findReceipt s.receipts id attempt with
    | some r => { s with store := s.store.condDelete pol.exactIdentity id.loc r.expect }
    | none => s
  | .respond id _ answer =>
    match s.jobs.find id with
    | some j => { s with receipts := respondReceipt s.receipts id j.attempt answer }
    | none => s
  | .close id attempt => { s with receipts := closeReceipt s.receipts id attempt }
  | .receiptPrune id attempt =>
    { s with receipts := s.receipts.filter fun r => !r.isFor id attempt }
  | .reap hash _ =>
    { s with objects := s.objects.filter fun o => !decide (o.hash = hash),
             epoch := s.epoch + 1 }
  | .writeOff loc =>
    { s with used := s.used - chargeAt s.ledger loc, ledger := discharge s.ledger loc,
             leaks := s.leaks.filter fun x => !decide (x.job.loc = loc) }
  | .hold bytes => { s with held := s.held + bytes }
  | .unhold bytes => { s with held := s.held - bytes }

/-- One step under a policy: any actor takes any step it is allowed. -/
def StepUnder (pol : Policy) (w : World) (tm : Timing) (s t : State) : Prop :=
  ∃ e, allowed pol w tm s e = true ∧ t = apply pol w tm s e

/-- One step of the specified protocol. -/
def Step (w : World) (tm : Timing) (s t : State) : Prop :=
  StepUnder .strict w tm s t

/-- A state the specified protocol reaches from an empty cache. -/
def Reachable (w : World) (tm : Timing) (s : State) : Prop :=
  Star (Step w tm) State.initial s

end Hub.Cache
