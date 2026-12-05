import Hub.Base

/-!
# The durable job: state and steps

The job table, the steps workers, the scheduler, and an operator may take,
and the decision procedure the reference executable runs. `Hub.Job` explains
the design and what backs each guard; this module is its definition.

* `Timing` holds the constants and `Timing.Valid` the inequalities between
  them. `Timing.webhook` and `Timing.placementScan` are what is deployed.
  `backoff` is the retry delay.
* `Phase` is where a job is in its life. `Job` is one row: identity, payload,
  prerequisites, phase, and the two counters that fence it. `State` is the
  table.
* Each transition is a function on one row that changes the row only if the
  row satisfies the transition's guard (`claimRow`, `completeRow`, and so
  on). This is the shape of `UPDATE jobs SET ... WHERE id = :id AND <guard>`,
  and it is what makes every guard a compare-and-swap on the row written.
* `Event` is one step of one actor, carrying that actor's own clock reading
  where it uses one. `Allowed` says when the step may happen (the statement
  would affect a row) and `apply` what it does. `Step` is any allowed step.
* `check` decides `Allowed` and names the reason for a refusal. `replay`
  stops at the first refusal; `trace` records each step's outcome and carries
  on, a refused step changing nothing.

## Theorems

* `Timing.webhook_valid`, `Timing.placementScan_valid`: the deployed
  constants satisfy the inequalities.
* `backoff_le_cap`, `backoff_pos`, `backoff_monotone`: the retry delay is
  capped, positive, and never shrinks as failures accumulate.
* `webhook_backoff_schedule`, `webhook_backoff_capped`: the deployed delays
  are 20, 40, 80, 160, and 320 seconds, and a long-failing job waits at most
  an hour.
* `supplied_iff`: what it means for a job's prerequisites to be satisfied.
* `check_sound`, `check_complete`: the decision accepts exactly the allowed
  steps.
* `replayFrom_reaches`, `replay_reaches`, `trace_reaches`: a replay takes
  only steps of the protocol.
-/

namespace Hub.Job

/-! ## Timing -/

/-- A job kind's constants. Times are seconds on the clock of whichever actor
uses them. -/
structure Timing where
  /-- How long a claim or heartbeat lasts. -/
  lease : Nat
  /-- The retry delay before doubling. -/
  backoffBase : Nat
  /-- The longest retry delay. -/
  backoffCap : Nat
  /-- How many attempts may fail before the job is dead. -/
  maxAttempts : Nat
  /-- How many times the job may be claimed in total, counting reclaims after
  an owner vanished. Bounds a job that kills every worker that touches it. -/
  maxClaims : Nat
  /-- How long a finished job is kept before it may be pruned. -/
  retention : Nat
  deriving DecidableEq, Repr

/-- The inequalities the protocol rests on. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- A claim lasts some positive time. -/
  lease_pos : 0 < tm.lease
  /-- A job gets at least one attempt. -/
  attempts_pos : 0 < tm.maxAttempts
  /-- Every attempt can be claimed at least once. -/
  claims_cover : tm.maxAttempts ≤ tm.maxClaims
  /-- A retry waits some positive time. -/
  base_pos : 0 < tm.backoffBase
  /-- The cap is not below the base. -/
  base_le_cap : tm.backoffBase ≤ tm.backoffCap

/-- Webhook deliveries: a 30 second claim, retry delays doubling from 10
seconds up to an hour, 6 attempts, at most 18 claims, kept 7 days. -/
def Timing.webhook : Timing :=
  { lease := 30, backoffBase := 10, backoffCap := 3600, maxAttempts := 6, maxClaims := 18,
    retention := 7 * 86400 }

/-- Placement scans: a 600 second claim (renewed by a 60 second heartbeat,
see `Hub.Lease.Timing.placementScan`), and the same retry policy. -/
def Timing.placementScan : Timing :=
  { lease := 600, backoffBase := 10, backoffCap := 3600, maxAttempts := 6, maxClaims := 18,
    retention := 7 * 86400 }

/-- The constants used where a job kind has no reason to differ. -/
def Timing.standard : Timing := Timing.webhook

/-- The webhook constants satisfy the inequalities. -/
theorem Timing.webhook_valid : Timing.webhook.Valid :=
  ⟨by decide, by decide, by decide, by decide, by decide⟩

/-- The placement scan constants satisfy the inequalities. -/
theorem Timing.placementScan_valid : Timing.placementScan.Valid :=
  ⟨by decide, by decide, by decide, by decide, by decide⟩

/-- The delay before the next attempt after `failures` failed attempts:
`min (base * 2 ^ failures) cap`. -/
def backoff (tm : Timing) (failures : Nat) : Nat :=
  min (tm.backoffBase * 2 ^ failures) tm.backoffCap

/-- A retry never waits longer than the cap. -/
theorem backoff_le_cap (tm : Timing) (failures : Nat) : backoff tm failures ≤ tm.backoffCap :=
  Nat.min_le_right _ _

/-- A retry always waits: a failing job cannot spin. -/
theorem backoff_pos {tm : Timing} (valid : tm.Valid) (failures : Nat) :
    0 < backoff tm failures := by
  have base := valid.base_pos
  have cap := valid.base_le_cap
  have power : 0 < 2 ^ failures := Nat.pow_pos (by decide)
  have : 0 < tm.backoffBase * 2 ^ failures := Nat.mul_pos base power
  simp only [backoff]
  omega

/-- The delay never shrinks as failures accumulate. -/
theorem backoff_monotone (tm : Timing) {fewer more : Nat} (le : fewer ≤ more) :
    backoff tm fewer ≤ backoff tm more := by
  have : tm.backoffBase * 2 ^ fewer ≤ tm.backoffBase * 2 ^ more :=
    Nat.mul_le_mul_left _ (Nat.pow_le_pow_right (by decide) le)
  simp only [backoff]
  omega

/-- The deployed delays after the first five failures. -/
theorem webhook_backoff_schedule :
    [1, 2, 3, 4, 5].map (backoff Timing.webhook) = [20, 40, 80, 160, 320] := by
  decide

/-- From the ninth failure on, the deployed delay is the one hour cap. -/
theorem webhook_backoff_capped : backoff Timing.webhook 9 = 3600 := by
  decide

/-! ## State -/

/-- Why a job is dead. -/
inductive Death where
  /-- Its attempts or its claims ran out. -/
  | exhausted
  /-- An operator abandoned it. -/
  | abandoned
  /-- A prerequisite is dead, so it can never run. -/
  | upstream
  deriving DecidableEq, Repr

/-- Where a job is in its life. -/
inductive Phase (ω ρ : Type) where
  /-- Waiting for prerequisites. -/
  | blocked
  /-- Ready to be claimed for its first attempt. -/
  | pending
  /-- Claimed by a worker until `expires` on the claimer's clock. The claim's
  number is the row's `claims` counter. -/
  | claimed (owner : ω) (expires : Nat)
  /-- An attempt failed; the next may start at `after`. -/
  | retry (after : Nat)
  /-- Finished with a result. Terminal. -/
  | succeeded (result : ρ)
  /-- Finished without a result, for the recorded reason. Terminal. -/
  | dead (reason : Death)
  deriving DecidableEq, Repr

variable {ι ω ρ β : Type}

/-- Whether a phase is terminal. -/
def Phase.terminal : Phase ω ρ → Bool
  | .succeeded _ => true
  | .dead _ => true
  | _ => false

/-- Whether a phase is `succeeded`. -/
def Phase.isSucceeded : Phase ω ρ → Bool
  | .succeeded _ => true
  | _ => false

/-- Whether a phase is `dead`. -/
def Phase.isDead : Phase ω ρ → Bool
  | .dead _ => true
  | _ => false

/-- Whether a phase is `blocked`. -/
def Phase.isBlocked : Phase ω ρ → Bool
  | .blocked => true
  | _ => false

/-- One job row. `ι` names jobs, `ω` names workers, `ρ` is the result type,
and `β` the payload, which the protocol never inspects. -/
structure Job (ι ω ρ β : Type) where
  /-- The job's identity. Unique in the table. -/
  id : ι
  /-- What the job is to do. -/
  payload : β
  /-- The jobs that must succeed before this one may run. -/
  needs : List ι
  /-- Where the job is in its life. -/
  phase : Phase ω ρ
  /-- How many attempts have been recorded as failed. The current attempt's
  number. -/
  attempt : Nat
  /-- How many times the job has been claimed. The current claim's number,
  and the fence every owner step compares. -/
  claims : Nat
  /-- When the job reached a terminal phase, on the clock of the actor that
  put it there. -/
  finished : Option Nat
  /-- The claim numbers under which a result was recorded. Proof bookkeeping:
  it lets a theorem say a result is recorded at most once. An implementation
  does not store it. -/
  recorded : List Nat
  deriving DecidableEq, Repr

/-- The identity an attempt presents to whatever receives its effect: the job
and the attempt number. A reclaim after a vanished owner keeps it, so the
receiver sees the same request again and can answer it idempotently. A
recorded failure changes it, so a new attempt is a distinguishable request. -/
def Job.request (j : Job ι ω ρ β) : ι × Nat :=
  (j.id, j.attempt)

/-- The job table. -/
structure State (ι ω ρ β : Type) where
  /-- The rows, in the order they were submitted. -/
  jobs : List (Job ι ω ρ β)

/-- The empty table. -/
def State.initial : State ι ω ρ β := ⟨[]⟩

/-- One step of a submitter, the scheduler, a worker, or an operator. Clock
readings are the actor's own. -/
inductive Event (ι ω ρ β : Type) where
  /-- A job is created with its prerequisites. -/
  | submit (id : ι) (payload : β) (needs : List ι)
  /-- The scheduler finds every prerequisite succeeded and makes the job
  ready. -/
  | release (id : ι)
  /-- A worker claims the job: a first claim, a due retry, or a reclaim of a
  claim that has expired by the claimer's clock. -/
  | claim (id : ι) (worker : ω) (now : Nat)
  /-- The owner extends its claim, naming its claim number. -/
  | heartbeat (id : ι) (claim : Nat) (now : Nat)
  /-- The owner records success, naming its claim number. -/
  | complete (id : ι) (claim : Nat) (result : ρ) (now : Nat)
  /-- The owner records a failed attempt, naming its claim number. -/
  | fail (id : ι) (claim : Nat) (now : Nat)
  /-- A reaper finds an expired claim on a job that may not be claimed again
  and records it dead. -/
  | lapse (id : ι) (now : Nat)
  /-- The scheduler finds a dead prerequisite and records the job dead. -/
  | cascade (id : ι) (now : Nat)
  /-- An operator abandons the job. -/
  | abandon (id : ι) (now : Nat)
  /-- A reaper deletes a finished job after its retention. -/
  | prune (id : ι) (now : Nat)
  /-- A worker process dies or is stopped. Nothing durable changes: the claim
  stays until it expires. -/
  | crash (worker : ω)

/-! ## Row guards -/

variable [DecidableEq ι]

/-- Whether a row may be claimed at a reading: it has claims left, and it is
pending, or a retry that is due, or a claim that has expired. -/
def claimable (tm : Timing) (now : Nat) (j : Job ι ω ρ β) : Bool :=
  decide (j.claims < tm.maxClaims) &&
    match j.phase with
    | .pending => true
    | .retry after => decide (after ≤ now)
    | .claimed _ expires => decide (expires ≤ now)
    | _ => false

/-- Whether a claim number is the row's current claim. This is the fence
every owner step compares. -/
def owned (claim : Nat) (j : Job ι ω ρ β) : Bool :=
  match j.phase with
  | .claimed _ _ => decide (j.claims = claim)
  | _ => false

/-- Whether a row's claim has expired with no claims left. -/
def lapsedOut (tm : Timing) (now : Nat) (j : Job ι ω ρ β) : Bool :=
  match j.phase with
  | .claimed _ expires => decide (expires ≤ now) && decide (tm.maxClaims ≤ j.claims)
  | _ => false

/-- Whether every prerequisite of a row is in the table and succeeded. A
prerequisite that is dead, for any reason, does not count. -/
def supplied (jobs : List (Job ι ω ρ β)) (j : Job ι ω ρ β) : Bool :=
  j.needs.all fun n => jobs.any fun k => decide (k.id = n) && k.phase.isSucceeded

/-- Whether some prerequisite of a row is dead. -/
def doomed (jobs : List (Job ι ω ρ β)) (j : Job ι ω ρ β) : Bool :=
  j.needs.any fun n => jobs.any fun k => decide (k.id = n) && k.phase.isDead

/-- Whether a row may be made ready: it is blocked and supplied. -/
def releasable (jobs : List (Job ι ω ρ β)) (j : Job ι ω ρ β) : Bool :=
  j.phase.isBlocked && supplied jobs j

/-- Whether a row may be recorded dead for its prerequisites: it is blocked
and doomed. -/
def cascadable (jobs : List (Job ι ω ρ β)) (j : Job ι ω ρ β) : Bool :=
  j.phase.isBlocked && doomed jobs j

/-- Whether a row may be deleted at a reading: it is terminal and its
retention has passed. -/
def prunable (tm : Timing) (now : Nat) (j : Job ι ω ρ β) : Bool :=
  j.phase.terminal &&
    match j.finished with
    | some done => decide (done + tm.retention ≤ now)
    | none => false

/-- Whether any row lists `id` as a prerequisite. -/
def referenced (jobs : List (Job ι ω ρ β)) (id : ι) : Bool :=
  jobs.any fun k => decide (id ∈ k.needs)

/-- Every prerequisite of a row is in the table and succeeded. -/
def Supplied (jobs : List (Job ι ω ρ β)) (j : Job ι ω ρ β) : Prop :=
  ∀ n ∈ j.needs, ∃ k ∈ jobs, k.id = n ∧ k.phase.isSucceeded = true

/-- The executable test for satisfied prerequisites means what it should. -/
theorem supplied_iff {jobs : List (Job ι ω ρ β)} {j : Job ι ω ρ β} :
    supplied jobs j = true ↔ Supplied jobs j := by
  simp [supplied, Supplied]

/-! ## Row transitions -/

/-- Claim: a claimable row becomes claimed by the worker for `lease` seconds
from its reading, under the next claim number. -/
def claimRow (tm : Timing) (worker : ω) (now : Nat) (j : Job ι ω ρ β) : Job ι ω ρ β :=
  if claimable tm now j then
    { j with phase := .claimed worker (now + tm.lease), claims := j.claims + 1 }
  else j

/-- Heartbeat: the row's current owner extends its claim. -/
def beatRow (tm : Timing) (claim now : Nat) (j : Job ι ω ρ β) : Job ι ω ρ β :=
  match j.phase with
  | .claimed worker _ =>
    if j.claims = claim then { j with phase := .claimed worker (now + tm.lease) } else j
  | _ => j

/-- Complete: the row's current owner records the result. -/
def completeRow (claim : Nat) (result : ρ) (now : Nat) (j : Job ι ω ρ β) : Job ι ω ρ β :=
  if owned claim j then
    { j with phase := .succeeded result, finished := some now, recorded := claim :: j.recorded }
  else j

/-- Fail: the row's current owner records a failed attempt. The job waits out
the backoff and may be claimed again, or is dead when its attempts or claims
have run out. -/
def failRow (tm : Timing) (claim now : Nat) (j : Job ι ω ρ β) : Job ι ω ρ β :=
  if owned claim j then
    if j.attempt + 1 < tm.maxAttempts ∧ j.claims < tm.maxClaims then
      { j with phase := .retry (now + backoff tm (j.attempt + 1)), attempt := j.attempt + 1 }
    else { j with phase := .dead .exhausted, attempt := j.attempt + 1, finished := some now }
  else j

/-- Lapse: an expired claim with no claims left becomes dead. -/
def lapseRow (tm : Timing) (now : Nat) (j : Job ι ω ρ β) : Job ι ω ρ β :=
  if lapsedOut tm now j then { j with phase := .dead .exhausted, finished := some now } else j

/-- Abandon: any row that is not terminal becomes dead, recorded as
abandoned. Never succeeded. -/
def abandonRow (now : Nat) (j : Job ι ω ρ β) : Job ι ω ρ β :=
  if j.phase.terminal then j else { j with phase := .dead .abandoned, finished := some now }

/-- Release: a blocked row whose prerequisites all succeeded becomes
pending. -/
def releaseRow (jobs : List (Job ι ω ρ β)) (j : Job ι ω ρ β) : Job ι ω ρ β :=
  if releasable jobs j then { j with phase := .pending } else j

/-- Cascade: a blocked row with a dead prerequisite becomes dead. -/
def cascadeRow (jobs : List (Job ι ω ρ β)) (now : Nat) (j : Job ι ω ρ β) : Job ι ω ρ β :=
  if cascadable jobs j then { j with phase := .dead .upstream, finished := some now } else j

/-- A row transition restricted to the rows named `id`. -/
def touch (id : ι) (f : Job ι ω ρ β → Job ι ω ρ β) (j : Job ι ω ρ β) : Job ι ω ρ β :=
  if j.id = id then f j else j

/-- The table after a row transition is applied to the rows named `id`. -/
def State.update (s : State ι ω ρ β) (id : ι) (f : Job ι ω ρ β → Job ι ω ρ β) :
    State ι ω ρ β :=
  ⟨s.jobs.map (touch id f)⟩

/-- The first row named `id`. -/
def State.find (s : State ι ω ρ β) (id : ι) : Option (Job ι ω ρ β) :=
  s.jobs.find? fun j => decide (j.id = id)

/-- Some row named `id` satisfies a guard: the statement `UPDATE ... WHERE id
= :id AND <guard>` would affect a row. -/
def Has (s : State ι ω ρ β) (id : ι) (guard : Job ι ω ρ β → Bool) : Prop :=
  ∃ j ∈ s.jobs, j.id = id ∧ guard j = true

/-- Whether a guarded row exists is decided by looking through the table. -/
instance (s : State ι ω ρ β) (id : ι) (guard : Job ι ω ρ β → Bool) :
    Decidable (Has s id guard) := by
  unfold Has; infer_instance

/-! ## Steps -/

/-- When a step may happen.

* `submit`: no row has the identity, and every prerequisite is a row. Backed
  by the primary key and a foreign key from the prerequisite edge to the job.
* `release`, `cascade`: the row is blocked and its prerequisites are all
  succeeded, or one is dead. The row's own phase is compared and swapped. The
  prerequisites are read from other rows, which is sound because a terminal
  phase never changes and a referenced row is never pruned: what was read is
  still true when the statement commits.
* `claim`, `heartbeat`, `complete`, `fail`, `lapse`, `abandon`: a guard on
  the row itself, compared and swapped by the statement that writes it.
* `prune`: the row is terminal and past its retention, and no row lists it as
  a prerequisite. Backed by the same foreign key, which refuses to delete a
  referenced row.
* `crash`: always. -/
def Allowed (tm : Timing) (s : State ι ω ρ β) : Event ι ω ρ β → Prop
  | .submit id _ needs => (∀ j ∈ s.jobs, j.id ≠ id) ∧ ∀ n ∈ needs, ∃ k ∈ s.jobs, k.id = n
  | .release id => Has s id (releasable s.jobs)
  | .claim id _ now => Has s id (claimable tm now)
  | .heartbeat id claim _ => Has s id (owned claim)
  | .complete id claim _ _ => Has s id (owned claim)
  | .fail id claim _ => Has s id (owned claim)
  | .lapse id now => Has s id (lapsedOut tm now)
  | .cascade id _ => Has s id (cascadable s.jobs)
  | .abandon id _ => Has s id (fun j => !j.phase.terminal)
  | .prune id now => Has s id (prunable tm now) ∧ referenced s.jobs id = false
  | .crash _ => True

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (tm : Timing) (s : State ι ω ρ β) (e : Event ι ω ρ β) : Decidable (Allowed tm s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. A new job with prerequisites starts blocked; one with
none starts pending. Every other step but `prune` applies its row transition
to the rows named. A crash changes nothing. -/
def apply (tm : Timing) (s : State ι ω ρ β) : Event ι ω ρ β → State ι ω ρ β
  | .submit id payload needs =>
    ⟨s.jobs ++
      [{ id := id, payload := payload, needs := needs,
         phase := if needs.isEmpty then .pending else .blocked,
         attempt := 0, claims := 0, finished := none, recorded := [] }]⟩
  | .release id => s.update id (releaseRow s.jobs)
  | .claim id worker now => s.update id (claimRow tm worker now)
  | .heartbeat id claim now => s.update id (beatRow tm claim now)
  | .complete id claim result now => s.update id (completeRow claim result now)
  | .fail id claim now => s.update id (failRow tm claim now)
  | .lapse id now => s.update id (lapseRow tm now)
  | .cascade id now => s.update id (cascadeRow s.jobs now)
  | .abandon id now => s.update id (abandonRow now)
  | .prune id now => ⟨s.jobs.filter fun j => !(decide (j.id = id) && prunable tm now j)⟩
  | .crash _ => s

/-- One step of the system: any actor takes any step it is allowed. -/
def Step (tm : Timing) (s t : State ι ω ρ β) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply tm s e

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- Submit: a job with this identity exists. -/
  | duplicateJob
  /-- Submit: a prerequisite is not a job. -/
  | unknownPrerequisite
  /-- No job has this identity. -/
  | noSuchJob
  /-- Release or cascade: the job is not blocked. -/
  | notBlocked
  /-- Release: a prerequisite has not finished. -/
  | prerequisitePending
  /-- Release: a prerequisite is dead. The job can only be cascaded or
  abandoned. -/
  | prerequisiteDead
  /-- Cascade: no prerequisite is dead. -/
  | prerequisitesAlive
  /-- Claim: the job is blocked or terminal. -/
  | notClaimable
  /-- Claim: the retry is not due by the claimer's clock. -/
  | notDue
  /-- Claim or lapse: the current claim has not expired by this clock. -/
  | stillClaimed
  /-- Claim: the job has used all its claims. It can only lapse. -/
  | claimsExhausted
  /-- Heartbeat, complete, or fail: the job is claimed under a later claim
  number. The caller was taken over. -/
  | superseded
  /-- Heartbeat, complete, fail, or lapse: the job is not claimed. It was
  settled, abandoned, or never claimed. -/
  | notClaimed
  /-- Lapse: the job has claims left; reclaim it instead. -/
  | reclaimable
  /-- Abandon: the job is already terminal. -/
  | alreadyTerminal
  /-- Prune: the job is not terminal. -/
  | notTerminal
  /-- Prune: the job's retention has not passed by this clock. -/
  | retained
  /-- Prune: another job lists this one as a prerequisite. -/
  | stillReferenced
  deriving DecidableEq, Repr

/-- The reason an owner step is refused. -/
def ownerReason (s : State ι ω ρ β) (id : ι) : Refusal :=
  match s.find id with
  | none => .noSuchJob
  | some j =>
    match j.phase with
    | .claimed _ _ => .superseded
    | _ => .notClaimed

/-- The reason a refused step is refused: the first condition that fails, for
the row with that identity. -/
def reason (tm : Timing) (s : State ι ω ρ β) : Event ι ω ρ β → Refusal
  | .submit id _ _ =>
    if s.jobs.any (fun j => decide (j.id = id)) then .duplicateJob else .unknownPrerequisite
  | .release id =>
    match s.find id with
    | none => .noSuchJob
    | some j =>
      if !j.phase.isBlocked then .notBlocked
      else if doomed s.jobs j then .prerequisiteDead
      else .prerequisitePending
  | .claim id _ now =>
    match s.find id with
    | none => .noSuchJob
    | some j =>
      match j.phase with
      | .pending => .claimsExhausted
      | .retry after => if after ≤ now then .claimsExhausted else .notDue
      | .claimed _ expires => if expires ≤ now then .claimsExhausted else .stillClaimed
      | _ => .notClaimable
  | .heartbeat id _ _ => ownerReason s id
  | .complete id _ _ _ => ownerReason s id
  | .fail id _ _ => ownerReason s id
  | .lapse id now =>
    match s.find id with
    | none => .noSuchJob
    | some j =>
      match j.phase with
      | .claimed _ expires => if expires ≤ now then .reclaimable else .stillClaimed
      | _ => .notClaimed
  | .cascade id _ =>
    match s.find id with
    | none => .noSuchJob
    | some j => if !j.phase.isBlocked then .notBlocked else .prerequisitesAlive
  | .abandon id _ =>
    match s.find id with
    | none => .noSuchJob
    | some _ => .alreadyTerminal
  | .prune id now =>
    match s.find id with
    | none => .noSuchJob
    | some j =>
      if !j.phase.terminal then .notTerminal
      else if !prunable tm now j then .retained
      else .stillReferenced
  | .crash _ => .noSuchJob

/-- Decides whether a step is allowed, and says why not. -/
def check (tm : Timing) (s : State ι ω ρ β) (e : Event ι ω ρ β) : Except Refusal Unit :=
  if Allowed tm s e then .ok () else .error (reason tm s e)

variable {tm : Timing}

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State ι ω ρ β} {e : Event ι ω ρ β} (accepted : check tm s e = .ok ()) :
    Allowed tm s e := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {s : State ι ω ρ β} {e : Event ι ω ρ β} (allowed : Allowed tm s e) :
    check tm s e = .ok () := by
  simp [check, allowed]

/-- Replays steps from a state, stopping at the first refusal with its
position and reason. -/
def replayFrom (tm : Timing) (index : Nat) (s : State ι ω ρ β) :
    List (Event ι ω ρ β) → Except (Nat × Refusal) (State ι ω ρ β)
  | [] => .ok s
  | e :: rest =>
    match check tm s e with
    | .ok () => replayFrom tm (index + 1) (apply tm s e) rest
    | .error why => .error (index, why)

/-- Replays steps from a state, stopping at the first refusal. -/
def replay (tm : Timing) (s : State ι ω ρ β) (events : List (Event ι ω ρ β)) :
    Except (Nat × Refusal) (State ι ω ρ β) :=
  replayFrom tm 0 s events

/-- Replays steps from a state, recording for each whether it was accepted. A
refused step changes nothing and the replay continues. -/
def trace (tm : Timing) (s : State ι ω ρ β) :
    List (Event ι ω ρ β) → List (Except Refusal Unit) × State ι ω ρ β
  | [] => ([], s)
  | e :: rest =>
    match check tm s e with
    | .ok () => (.ok () :: (trace tm (apply tm s e) rest).1, (trace tm (apply tm s e) rest).2)
    | .error why => (.error why :: (trace tm s rest).1, (trace tm s rest).2)

/-- A replay that finishes took only steps of the protocol. -/
theorem replayFrom_reaches :
    ∀ (events : List (Event ι ω ρ β)) (index : Nat) (s t : State ι ω ρ β),
      replayFrom tm index s events = .ok t → Star (Step tm) s t
  | [], _, s, t, done => by
    simp only [replayFrom, Except.ok.injEq] at done
    exact done ▸ .refl s
  | e :: rest, index, s, t, done => by
    simp only [replayFrom] at done
    split at done
    · next accepted =>
      exact Star.head ⟨e, check_sound accepted, rfl⟩ (replayFrom_reaches rest _ _ t done)
    · cases done

/-- A replay that finishes took only steps of the protocol, so every theorem
about reachable states holds of its result. -/
theorem replay_reaches {events : List (Event ι ω ρ β)} {s t : State ι ω ρ β}
    (done : replay tm s events = .ok t) : Star (Step tm) s t :=
  replayFrom_reaches events 0 s t done

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches :
    ∀ (events : List (Event ι ω ρ β)) (s : State ι ω ρ β), Star (Step tm) s (trace tm s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches rest _)
    · exact trace_reaches rest s

end Hub.Job
