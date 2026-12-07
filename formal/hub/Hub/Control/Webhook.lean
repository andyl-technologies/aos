import Hub.Job
import Hub.Clock
import Hub.Sql.Guard

/-!
# Webhook deliveries

When an outbox event is materialized (`Hub.Control.Outbox`), one delivery row
is inserted for every subscribed webhook. A delivery worker claims a row,
POSTs the event to the subscriber, and records the outcome. This module
specifies the delivery row, the worker's rule for when it may POST, the retry
schedule, and what the signature covers.

## A delivery is a job

A delivery row is a durable job (`Hub.Job`) whose identity is the pair
(webhook, event), under the constants `Hub.Job.Timing.webhook`.

```text
 delivery state   job phase
 --------------   -----------------------------------------
 pending          pending | claimed | retry (waiting out the backoff)
 delivered        succeeded
 failed           dead (exhausted after 6 attempts | abandoned)
```

The outcome write is fenced by the claim number, so a worker that was taken
over cannot overwrite the outcome a later worker recorded (`stale_ack_refused`).

## Design decisions

**At least once, with a stable identity.** The Hub cannot know whether a
subscriber processed a POST whose reply was lost, so it POSTs again. Every
POST of one delivery row, on every attempt and under every claim, carries the
same delivery identity: the row's (webhook, event) pair, sent as
`X-AOS-Delivery-ID`. A subscriber deduplicates on it. `delivered` is recorded
only by a worker that POSTed (`delivered_was_posted`).

**A claim covers only as many POSTs as fit in its lease.** A worker that
claims a batch POSTs its rows one after another, each for up to `postTimeout`
seconds. If the batch is larger than the lease allows, the later rows are
POSTed after the claim on them expired, while another worker that reclaimed
them POSTs them too. The specification bounds the batch:

```text
 batch * postTimeout + margin ≤ lease        and        skew ≤ margin
```

and gives the worker one rule, `mayPost`: start a POST only if, by the
worker's own clock, the POST's whole timeout plus the margin fits before the
claim's expiry. Under these inequalities every row of a batch may be posted
(`batch_fits`), and a POST started under the rule has ended before any
worker whose clock agrees within the skew bound can reclaim the row
(`post_ends_before_reclaim`). The deployed constants take the simplest
choice, one delivery per claim: a 30 second lease, a 15 second POST timeout,
a 10 second margin. `unbounded_batch_overlaps` shows what 100 rows under one
30 second lease does. This is the only place a clock assumption is used, and
it protects only against *concurrent* duplicates; the fence, not the clock,
protects the recorded outcome.

**Backoff.** After `attempts` failed attempts the next one waits
`min(10 * 2^attempts, 3600)` seconds; after 6 failed attempts the delivery
is `failed`. `backoffSecs` is that function exactly as the implementation
computes it, including its clamp of the exponent, and
`backoffSecs_eq_job` shows the job protocol's delay is the same function.

**The signature covers the delivery identity, a timestamp, and the body.**
A signature over the body alone verifies forever: anyone who captures one
delivery can replay it at any later time (`bodyOnly_replay_forever`). The
specification signs `(delivery id, timestamp, body)` with the webhook's
secret and the subscriber rejects a timestamp further than `tolerance` from
its own clock. A captured delivery then stops verifying once the tolerance
has passed (`replay_expires`), and changing the timestamp to make it fresh
breaks the signature (`retimed_replay_refused`, under the assumption that
the MAC has no collisions). Within the tolerance a replay is caught by the
subscriber's deduplication on the signed delivery identity. Each attempt is
signed with the time of that attempt.

**Deleting a webhook terminates its deliveries.** The webhook row is marked
deleted in one step. From that step on, no delivery is enqueued for it and
none of its deliveries can be claimed, renewed, retried, or recorded
delivered: those statements join the webhook row and require it to be active
(`deleted_webhook_inert`). A reaper records each remaining delivery as
failed (`deleted_delivery_can_terminate`) and they are pruned after their
retention. A POST already in flight when the webhook is deleted may still
arrive; its outcome is refused.

## What backs each guard

`guards` lists them. The row guards are the job protocol's
compare-and-swap. "The webhook is active" is read from the webhook row in
the same statement; it is sound because deletion is a monotone flag on that
row.

## Theorems

* `backoffSecs_eq`, `backoffSecs_eq_job`, `backoffSecs_schedule`,
  `backoffSecs_capped`, `total_wait`: the retry delay is
  `min(10 * 2^attempts, 3600)`, equal to the job protocol's, 10 to 320
  seconds over the first attempts, capped at an hour, about ten minutes in
  total before a delivery fails.
* `Posting.standard_valid`: the deployed constants satisfy the inequalities.
* `batch_fits`: every POST of a batch within the bound may start.
* `post_ends_before_reclaim`: a POST started under the rule ends before a
  worker within the skew bound can reclaim the row.
* `unbounded_batch_overlaps`: 100 rows under one 30 second lease are still
  being posted when the claim expires.
* `verify_fresh`, `replay_expires`, `retimed_replay_refused`,
  `bodyOnly_replay_forever`: what a timestamped signature gives and what a
  body-only signature does not.
* `check_sound`, `check_complete`, `trace_reaches`, `guards_backed`.
* `Inv.step`, `Inv.reach`: the invariant, including the job invariant, holds
  in every reachable state.
* `one_row_per_pair`: one delivery row per (webhook, event).
* `delivered_was_posted`: a delivered row was POSTed.
* `stale_ack_refused`: after a reclaim, the previous worker's outcome is
  refused.
* `deleted_webhook_inert`: a deleted webhook's deliveries accept no enqueue,
  claim, heartbeat, failure, or delivered outcome.
* `deleted_delivery_can_terminate`, `claimable_can_deliver`,
  `claimed_can_exit`: every delivery has an exit.
* `work_cannot_bypass`: a worker step can neither create a delivery, record
  it delivered without the POST, nor terminate it.
-/

namespace Hub.Control.Webhook

open Hub

/-! ## Backoff -/

/-- The delay in seconds before the next attempt after `attempts` failed
attempts, as the implementation computes it: the exponent is clamped to 16,
the base is 10 seconds, and the result is capped at one hour. -/
def backoffSecs (attempts : Nat) : Nat :=
  min (10 * 2 ^ min attempts 16) 3600

/-- The clamp never matters: the delay is `min(10 * 2^attempts, 3600)`. -/
theorem backoffSecs_eq (attempts : Nat) : backoffSecs attempts = min (10 * 2 ^ attempts) 3600 := by
  unfold backoffSecs
  by_cases small : attempts ≤ 16
  · rw [Nat.min_eq_left small]
  · have large : 2 ^ 16 ≤ 2 ^ attempts := Nat.pow_le_pow_right (by decide) (by omega)
    have : (2 : Nat) ^ 16 = 65536 := by decide
    have clamp : min attempts 16 = 16 := Nat.min_eq_right (by omega)
    rw [clamp]
    omega

/-- The job protocol's retry delay under the webhook constants is this
function. -/
theorem backoffSecs_eq_job (attempts : Nat) :
    backoffSecs attempts = Job.backoff Job.Timing.webhook attempts := by
  rw [backoffSecs_eq]
  rfl

/-- The delays after zero to six failed attempts. A delivery's first retry,
after one failure, waits 20 seconds. -/
theorem backoffSecs_schedule :
    [0, 1, 2, 3, 4, 5, 6].map backoffSecs = [10, 20, 40, 80, 160, 320, 640] := by
  decide

/-- From the ninth failure on the delay would be the one hour cap. -/
theorem backoffSecs_capped : backoffSecs 9 = 3600 ∧ backoffSecs 100 = 3600 := by
  decide

/-- A delivery makes 6 attempts with 5 waits between them, 620 seconds in
all, before it is recorded failed. -/
theorem total_wait :
    Job.Timing.webhook.maxAttempts = 6 ∧ ([1, 2, 3, 4, 5].map backoffSecs).sum = 620 := by
  decide

/-! ## When a worker may POST -/

/-- The constants of a delivery worker. Times are seconds on the worker's
own clock. -/
structure Posting where
  /-- How long a claim lasts. -/
  lease : Nat
  /-- The longest one POST may take before the worker gives up on it. -/
  postTimeout : Nat
  /-- The most deliveries one claim statement may take. -/
  batch : Nat
  /-- How long before the claim's expiry the worker stops starting POSTs. -/
  margin : Nat
  /-- The assumed bound on clock disagreement between workers. -/
  skew : Nat
  deriving DecidableEq, Repr

/-- The inequalities the posting rule rests on. -/
structure Posting.Valid (tm : Posting) : Prop where
  /-- A claim takes at least one delivery. -/
  batch_pos : 0 < tm.batch
  /-- A whole batch, posted one after another at the full timeout each,
  finishes at least `margin` before the claim expires. -/
  batch_fits : tm.batch * tm.postTimeout + tm.margin ≤ tm.lease
  /-- Stopping `margin` early covers the clock disagreement. -/
  skew_covered : tm.skew ≤ tm.margin

/-- The deployed constants: one delivery per claim, a 30 second lease, a 15
second POST timeout, stop 10 seconds early, 5 seconds of skew. -/
def Posting.standard : Posting :=
  { lease := 30, postTimeout := 15, batch := 1, margin := 10, skew := 5 }

/-- The deployed constants satisfy the inequalities. -/
theorem Posting.standard_valid : Posting.standard.Valid :=
  ⟨by decide, by decide, by decide⟩

/-- The worker's rule: it may start a POST at its reading `now` only if the
whole timeout and the margin fit before the claim's expiry. -/
def mayPost (tm : Posting) (now expires : Nat) : Bool :=
  decide (now + tm.postTimeout + tm.margin ≤ expires)

/-- Every delivery of a batch within the bound may be posted: a worker that
claimed at `claimed` and has spent at most the full timeout on each of the
`done` deliveries before this one is still allowed to start. -/
theorem batch_fits {tm : Posting} (valid : tm.Valid) {claimed now done : Nat}
    (within : done < tm.batch) (elapsed : now ≤ claimed + done * tm.postTimeout) :
    mayPost tm now (claimed + tm.lease) = true := by
  have fits := valid.batch_fits
  have : (done + 1) * tm.postTimeout ≤ tm.batch * tm.postTimeout :=
    Nat.mul_le_mul_right _ within
  rw [Nat.add_mul, Nat.one_mul] at this
  simp only [mayPost, decide_eq_true_eq]
  omega

/-- **No concurrent duplicate.** A POST started under the rule at the
worker's reading `start` has ended, by the worker's own clock, no later than
the instant another worker can reclaim the row, provided the two clocks
agree within the skew bound at that instant. `mine` and `other` are the two
workers' readings at the instant of the reclaim, and `reclaim` says the
reclaimer's clock has reached the expiry. The POST's own deadline
(`start + postTimeout` on the worker's clock) is the platform fact the
worker's HTTP client enforces. -/
theorem post_ends_before_reclaim {tm : Posting} (valid : tm.Valid) {start expires mine other : Nat}
    (may : mayPost tm start expires = true) (agree : Clock.Agree ⟨tm.skew⟩ mine other)
    (reclaim : expires ≤ other) : start + tm.postTimeout ≤ mine := by
  have := valid.skew_covered
  have := agree.2
  simp only [mayPost, decide_eq_true_eq] at may
  simp only at *
  omega

/-- The deployed shape before the bound: up to 100 deliveries under one 30
second lease, posted one after another with a 15 second timeout. After two
slow subscribers the worker's third POST starts exactly when the claim
expires, so it is not allowed by the rule, and a second worker with an
identical clock may reclaim the row at that same instant and POST it too. -/
theorem unbounded_batch_overlaps :
    let tm : Posting := { lease := 30, postTimeout := 15, batch := 100, margin := 0, skew := 0 }
    let expires := 0 + tm.lease
    let thirdStart := 2 * tm.postTimeout
    ¬ tm.Valid ∧ mayPost tm thirdStart expires = false ∧ expires ≤ thirdStart := by
  refine ⟨fun valid => ?_, by decide, by decide⟩
  have := valid.batch_fits
  simp only at this
  omega

/-! ## What the signature covers -/

/-- What is signed: the stable delivery identity, the time of this attempt,
and the body. -/
structure Message (β : Type) where
  /-- The delivery's stable identity, repeated by every retry. -/
  deliveryId : Nat
  /-- When this attempt was signed, on the sender's clock. -/
  timestamp : Nat
  /-- The exact body bytes. -/
  body : β
  deriving DecidableEq

/-- A delivery as it arrives at the subscriber: the message and its tag. -/
structure Signed (β τ : Type) where
  /-- The message the headers and body claim. -/
  message : Message β
  /-- The signature presented. -/
  tag : τ

variable {β τ : Type} [DecidableEq τ]

/-- The subscriber's check: the tag is the MAC of the identity, timestamp,
and body under the shared secret, and the timestamp is within `tolerance`
seconds of the subscriber's clock. -/
def verify (mac : Message β → τ) (tolerance now : Nat) (d : Signed β τ) : Bool :=
  decide (d.tag = mac d.message) && decide (d.message.timestamp ≤ now + tolerance) &&
    decide (now ≤ d.message.timestamp + tolerance)

/-- A check that covers the body only, as a signature with no timestamp
does. -/
def verifyBodyOnly (mac : β → τ) (d : Signed β τ) : Bool :=
  decide (d.tag = mac d.message.body)

/-- A delivery signed by the Hub and received within the tolerance
verifies. -/
theorem verify_fresh (mac : Message β → τ) {tolerance now : Nat} (m : Message β)
    (early : m.timestamp ≤ now + tolerance) (late : now ≤ m.timestamp + tolerance) :
    verify mac tolerance now ⟨m, mac m⟩ = true := by
  simp [verify, early, late]

/-- A captured delivery stops verifying once the tolerance has passed,
whatever its tag. -/
theorem replay_expires (mac : Message β → τ) {tolerance now : Nat} (d : Signed β τ)
    (old : d.message.timestamp + tolerance < now) : verify mac tolerance now d = false := by
  simp only [verify, Bool.and_eq_false_iff, decide_eq_false_iff_not]
  exact .inr (by omega)

/-- Replaying a captured delivery under a different timestamp, identity, or
body, with the captured tag, is refused. `collisionFree` is the assumption
on the MAC: without the secret, the only tag an attacker has is the captured
one, and it is the tag of no other message. -/
theorem retimed_replay_refused (mac : Message β → τ)
    (collisionFree : ∀ a b : Message β, mac a = mac b → a = b) {tolerance now : Nat}
    (captured forged : Message β) (changed : forged ≠ captured) :
    verify mac tolerance now ⟨forged, mac captured⟩ = false := by
  have : mac captured ≠ mac forged := fun same => changed (collisionFree _ _ same).symm
  simp [verify, this]

/-- With a signature over the body alone, a captured delivery verifies at
every later time, under any timestamp and any delivery identity the replayer
chooses. -/
theorem bodyOnly_replay_forever (mac : β → τ) (captured : Message β) (deliveryId later : Nat) :
    verifyBodyOnly mac ⟨⟨deliveryId, later, captured.body⟩, mac captured.body⟩ = true := by
  simp [verifyBodyOnly]

/-! ## The delivery table -/

/-- A delivery row: a job named by (webhook, event), with no payload the
protocol inspects and no result beyond success. -/
abbrev Row (ω φ : Type) := Job.Job (ω × Nat) φ Unit Unit

/-- One POST that was sent. Proof bookkeeping. -/
structure Post (ω : Type) where
  /-- The delivery row, which is also the delivery identity sent. -/
  delivery : ω × Nat
  /-- The claim number of the worker that sent it. -/
  claim : Nat
  deriving DecidableEq, Repr

/-- The delivery table and the webhooks it delivers to. -/
structure State (ω φ : Type) where
  /-- The delivery rows. -/
  jobs : Job.State (ω × Nat) φ Unit Unit
  /-- The webhooks that have been deleted. Never shrinks. -/
  deleted : List ω
  /-- Every POST sent, newest first. -/
  posts : List (Post ω)

/-- No deliveries. -/
def State.initial {ω φ : Type} : State ω φ :=
  { jobs := Job.State.initial, deleted := [], posts := [] }

/-- One step of the outbox drainer, a delivery worker, an administrator, or
a reaper. -/
inductive Event (ω φ : Type) where
  /-- The drain of an outbox event inserts the delivery row for one
  subscribed webhook. -/
  | enqueue (webhook : ω) (event : Nat)
  /-- A worker or reaper step of the job protocol: claim, heartbeat, fail,
  lapse, prune, crash. -/
  | work (step : Job.Event (ω × Nat) φ Unit Unit)
  /-- A worker that was granted a claim POSTs the delivery. -/
  | post (delivery : ω × Nat) (claim : Nat)
  /-- A worker that POSTed and got a success reply records the delivery
  delivered, under its claim. -/
  | ack (delivery : ω × Nat) (claim : Nat) (now : Nat)
  /-- An administrator deletes a webhook. -/
  | delete (webhook : ω)
  /-- A reaper records a deleted webhook's delivery as failed. -/
  | terminate (delivery : ω × Nat) (now : Nat)

variable {ω φ : Type} [DecidableEq ω]

/-- Whether a job step is one a worker or reaper takes through `work`.
Enqueueing, recording delivered, and terminating have their own steps. -/
def workerStep : Job.Event (ω × Nat) φ Unit Unit → Bool
  | .submit _ _ _ => false
  | .complete _ _ _ _ => false
  | .abandon _ _ => false
  | _ => true

/-- The webhook whose row must be active for a job step to be accepted: the
steps that keep a delivery going. Lapse and prune clean up and are always
allowed. -/
def needsActive : Job.Event (ω × Nat) φ Unit Unit → Option ω
  | .claim id _ _ => some id.1
  | .heartbeat id _ _ => some id.1
  | .fail id _ _ => some id.1
  | _ => none

/-- Whether a job step's webhook, if it needs one, is not deleted. -/
def activeFor (deleted : List ω) (step : Job.Event (ω × Nat) φ Unit Unit) : Bool :=
  match needsActive step with
  | some webhook => !deleted.contains webhook
  | none => true

/-- Whether a claim number was ever granted for a row. -/
def granted (claim : Nat) (j : Row ω φ) : Bool :=
  decide (0 < claim) && decide (claim ≤ j.claims)

/-- When a step may happen.

* `enqueue`: the webhook is not deleted and no row exists for the pair.
* `work`: the job protocol allows the step, and the webhook is not deleted
  if the step keeps the delivery going.
* `post`: the claim number was granted for the row. The database does not
  see a POST; the worker follows `mayPost`.
* `ack`: the worker POSTed under this claim, the webhook is not deleted, and
  the job protocol accepts the completion: the claim is current.
* `delete`: the webhook is not already deleted.
* `terminate`: the webhook is deleted and the row is not terminal. -/
def Allowed (tm : Job.Timing) (s : State ω φ) : Event ω φ → Prop
  | .enqueue webhook event =>
    webhook ∉ s.deleted ∧ Job.Allowed tm s.jobs (.submit (webhook, event) () [])
  | .work step => workerStep step = true ∧ activeFor s.deleted step = true ∧
      Job.Allowed tm s.jobs step
  | .post delivery claim => Job.Has s.jobs delivery (granted claim)
  | .ack delivery claim now =>
    ⟨delivery, claim⟩ ∈ s.posts ∧ delivery.1 ∉ s.deleted ∧
      Job.Allowed tm s.jobs (.complete delivery claim () now)
  | .delete webhook => webhook ∉ s.deleted
  | .terminate delivery now =>
    delivery.1 ∈ s.deleted ∧ Job.Allowed tm s.jobs (.abandon delivery now)

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (tm : Job.Timing) (s : State ω φ) (e : Event ω φ) : Decidable (Allowed tm s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. -/
def apply (tm : Job.Timing) (s : State ω φ) : Event ω φ → State ω φ
  | .enqueue webhook event =>
    { s with jobs := Job.apply tm s.jobs (.submit (webhook, event) () []) }
  | .work step => { s with jobs := Job.apply tm s.jobs step }
  | .post delivery claim => { s with posts := ⟨delivery, claim⟩ :: s.posts }
  | .ack delivery claim now =>
    { s with jobs := Job.apply tm s.jobs (.complete delivery claim () now) }
  | .delete webhook => { s with deleted := webhook :: s.deleted }
  | .terminate delivery now => { s with jobs := Job.apply tm s.jobs (.abandon delivery now) }

/-- One step of the system: any actor takes any step it is allowed. -/
def Step (tm : Job.Timing) (s t : State ω φ) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply tm s e

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The job protocol refuses the step, for its reason. -/
  | job (why : Job.Refusal)
  /-- Work: the step has its own event. -/
  | notWorkerStep
  /-- The webhook was deleted. -/
  | webhookDeleted
  /-- Post: no such delivery, or the claim number was never granted. -/
  | notGranted
  /-- Ack: the worker did not POST under this claim. -/
  | notPosted
  /-- Delete: the webhook is already deleted. -/
  | alreadyDeleted
  /-- Terminate: the webhook is not deleted. -/
  | webhookActive
  deriving DecidableEq, Repr

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (tm : Job.Timing) (s : State ω φ) : Event ω φ → Refusal
  | .enqueue webhook event =>
    if webhook ∈ s.deleted then .webhookDeleted
    else .job (Job.reason tm s.jobs (.submit (webhook, event) () []))
  | .work step =>
    if workerStep step = false then .notWorkerStep
    else if activeFor s.deleted step = false then .webhookDeleted
    else .job (Job.reason tm s.jobs step)
  | .post _ _ => .notGranted
  | .ack delivery claim now =>
    if ⟨delivery, claim⟩ ∉ s.posts then .notPosted
    else if delivery.1 ∈ s.deleted then .webhookDeleted
    else .job (Job.reason tm s.jobs (.complete delivery claim () now))
  | .delete _ => .alreadyDeleted
  | .terminate delivery now =>
    if delivery.1 ∉ s.deleted then .webhookActive
    else .job (Job.reason tm s.jobs (.abandon delivery now))

/-- Decides whether a step is allowed, and says why not. -/
def check (tm : Job.Timing) (s : State ω φ) (e : Event ω φ) : Except Refusal Unit :=
  if Allowed tm s e then .ok () else .error (reason tm s e)

variable {tm : Job.Timing}

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State ω φ} {e : Event ω φ} (accepted : check tm s e = .ok ()) :
    Allowed tm s e := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {s : State ω φ} {e : Event ω φ} (allowed : Allowed tm s e) :
    check tm s e = .ok () := by
  simp [check, allowed]

/-- Replays steps, recording for each whether it was accepted. A refused step
changes nothing and the replay continues. -/
def trace (tm : Job.Timing) (s : State ω φ) :
    List (Event ω φ) → List (Except Refusal Unit) × State ω φ
  | [] => ([], s)
  | e :: rest =>
    match check tm s e with
    | .ok () => (.ok () :: (trace tm (apply tm s e) rest).1, (trace tm (apply tm s e) rest).2)
    | .error why => (.error why :: (trace tm s rest).1, (trace tm s rest).2)

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches :
    ∀ (events : List (Event ω φ)) (s : State ω φ), Star (Step tm) s (trace tm s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches rest _)
    · exact trace_reaches rest s

/-! ## What backs each guard -/

open Hub.Sql in
/-- The guards of the delivery transactions. -/
def guards : List GuardDecl :=
  [ { transition := "enqueue", guard := "no row exists for (webhook, event)",
      backing := .uniqueKey, row := "webhook_deliveries (webhook_id, outbox_event_id)" },
    { transition := "enqueue", guard := "the webhook is not deleted",
      backing := .lockedRow, row := "foreign key to webhooks (id)" },
    { transition := "work", guard := "the job protocol's guard on the row",
      backing := .compareAndSwap, row := "webhook_deliveries (state, claims, claim_expires_at)" },
    { transition := "work", guard := "the webhook is active",
      backing := .stableFact, row := "webhooks.deleted_at, a monotone flag read in the statement" },
    { transition := "ack", guard := "the claim number is current",
      backing := .compareAndSwap, row := "webhook_deliveries (claims, state)" },
    { transition := "ack", guard := "the webhook is active",
      backing := .stableFact, row := "webhooks.deleted_at, a monotone flag read in the statement" },
    { transition := "delete", guard := "the webhook is not already deleted",
      backing := .compareAndSwap, row := "webhooks.deleted_at" },
    { transition := "terminate", guard := "the webhook is deleted",
      backing := .stableFact, row := "webhooks.deleted_at, a monotone flag" },
    { transition := "terminate", guard := "the row is not terminal",
      backing := .compareAndSwap, row := "webhook_deliveries.state" } ]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (tm : Job.Timing) (s : State ω φ) : Prop where
  /-- The delivery rows satisfy the job invariant. -/
  rows : Job.Inv tm s.jobs
  /-- A delivered row was POSTed. -/
  delivered_posted : ∀ j ∈ s.jobs.jobs, j.phase.isSucceeded = true →
    ∃ p ∈ s.posts, p.delivery = j.id

omit [DecidableEq ω] in
/-- The initial state satisfies the invariant. -/
theorem Inv.initial : Inv tm (State.initial : State ω φ) :=
  ⟨Job.Inv.initial tm, fun _ h => nomatch h⟩

/-- A step that is neither a submit nor a completion makes no row
succeeded that was not. -/
theorem no_new_success (a : Job.State (ω × Nat) φ Unit Unit)
    (step : Job.Event (ω × Nat) φ Unit Unit)
    (quiet : ∀ id claim result now, step ≠ .complete id claim result now) :
    ∀ j' ∈ (Job.apply tm a step).jobs, j'.phase.isSucceeded = true →
      ∃ j ∈ a.jobs, j.id = j'.id ∧ j.phase.isSucceeded = true := by
  intro j' hj' done
  cases step with
  | complete id claim result now => exact absurd rfl (quiet id claim result now)
  | submit id payload needs =>
    simp only [Job.apply, List.mem_append, List.mem_singleton] at hj'
    rcases hj' with hj' | rfl
    · exact ⟨j', hj', rfl, done⟩
    · by_cases empty : needs.isEmpty <;> simp [empty, Job.Phase.isSucceeded] at done
  | prune id now =>
    simp only [Job.apply, List.mem_filter] at hj'
    exact ⟨j', hj'.1, rfl, done⟩
  | crash worker => exact ⟨j', hj', rfl, done⟩
  | release id =>
    obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hj'
    refine ⟨j, hj, ?_, ?_⟩ <;>
      grind [Job.touch, Job.releaseRow, Job.Phase.isSucceeded, Job.releasable, Job.Phase.isBlocked]
  | claim id worker now =>
    obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hj'
    refine ⟨j, hj, ?_, ?_⟩ <;>
      grind [Job.touch, Job.claimRow, Job.Phase.isSucceeded, Job.claimable]
  | heartbeat id claim now =>
    obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hj'
    refine ⟨j, hj, ?_, ?_⟩ <;> grind [Job.touch, Job.beatRow, Job.Phase.isSucceeded]
  | fail id claim now =>
    obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hj'
    refine ⟨j, hj, ?_, ?_⟩ <;>
      grind [Job.touch, Job.failRow, Job.Phase.isSucceeded, Job.owned]
  | lapse id now =>
    obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hj'
    refine ⟨j, hj, ?_, ?_⟩ <;>
      grind [Job.touch, Job.lapseRow, Job.Phase.isSucceeded, Job.lapsedOut]
  | cascade id now =>
    obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hj'
    refine ⟨j, hj, ?_, ?_⟩ <;>
      grind [Job.touch, Job.cascadeRow, Job.Phase.isSucceeded, Job.cascadable, Job.Phase.isBlocked]
  | abandon id now =>
    obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hj'
    refine ⟨j, hj, ?_, ?_⟩ <;>
      grind [Job.touch, Job.abandonRow, Job.Phase.isSucceeded, Job.Phase.terminal]

/-- Every step keeps the invariant. -/
theorem Inv.step (valid : tm.Valid) {s t : State ω φ} (inv : Inv tm s) (step : Step tm s t) :
    Inv tm t := by
  obtain ⟨e, allowed, rfl⟩ := step
  have quiet : ∀ (step : Job.Event (ω × Nat) φ Unit Unit), Job.Allowed tm s.jobs step →
      (∀ id claim result now, step ≠ .complete id claim result now) →
      Inv tm { s with jobs := Job.apply tm s.jobs step } := by
    intro step ok notComplete
    refine ⟨inv.rows.step valid ⟨step, ok, rfl⟩, ?_⟩
    intro j' hj' done
    obtain ⟨j, hj, same, was⟩ := no_new_success s.jobs step notComplete j' hj' done
    obtain ⟨p, hp, named⟩ := inv.delivered_posted j hj was
    exact ⟨p, hp, named.trans same⟩
  cases e with
  | enqueue webhook event => exact quiet _ allowed.2 (fun _ _ _ _ h => nomatch h)
  | work step =>
    refine quiet step allowed.2.2 ?_
    rintro id claim result now rfl
    exact nomatch allowed.1
  | post delivery claim =>
    refine ⟨inv.rows, fun j hj done => ?_⟩
    obtain ⟨p, hp, named⟩ := inv.delivered_posted j hj done
    exact ⟨p, List.mem_cons_of_mem _ hp, named⟩
  | ack delivery claim now =>
    obtain ⟨posted, _, ok⟩ := allowed
    refine ⟨inv.rows.step valid ⟨_, ok, rfl⟩, ?_⟩
    intro j' hj' done
    obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hj'
    by_cases same : j.id = delivery
    · refine ⟨⟨delivery, claim⟩, posted, ?_⟩
      have law := Job.touch_lawful (tm := tm)
        (Job.completeRow_lawful s.jobs.jobs claim () now) delivery
      exact (same.symm.trans (law.id j).symm)
    · have : Job.touch delivery (Job.completeRow claim () now) j = j := by simp [Job.touch, same]
      rw [this] at done ⊢
      exact inv.delivered_posted j hj done
  | delete webhook => exact ⟨inv.rows, inv.delivered_posted⟩
  | terminate delivery now => exact quiet _ allowed.2 (fun _ _ _ _ h => nomatch h)

/-- The invariant holds in every state reachable from one where it holds. -/
theorem Inv.reach (valid : tm.Valid) {s t : State ω φ} (run : Star (Step tm) s t)
    (inv : Inv tm s) : Inv tm t :=
  Star.invariant (inv := Inv tm) (fun _ _ i st => i.step valid st) run inv

/-! ## Safety -/

omit [DecidableEq ω] in
/-- One delivery row per (webhook, event): two rows with one identity are
one row. -/
theorem one_row_per_pair {s : State ω φ} (inv : Inv tm s) {a b : Row ω φ} (ha : a ∈ s.jobs.jobs)
    (hb : b ∈ s.jobs.jobs) (same : a.id = b.id) : a = b :=
  Job.unique_row inv.rows.ids_unique ha hb same

omit [DecidableEq ω] in
/-- A delivery recorded delivered was POSTed at least once, under its stable
identity. -/
theorem delivered_was_posted {s : State ω φ} (inv : Inv tm s) {j : Row ω φ}
    (hj : j ∈ s.jobs.jobs) (done : j.phase.isSucceeded = true) :
    ∃ p ∈ s.posts, p.delivery = j.id :=
  inv.delivered_posted j hj done

/-- After another worker reclaims a delivery, the previous worker's outcome
is refused, whatever the clocks were: it can neither record the delivery
delivered nor record a failure that would schedule a retry. -/
theorem stale_ack_refused (valid : tm.Valid) {s : State ω φ} (inv : Inv tm s) {j : Row ω φ}
    (hj : j ∈ s.jobs.jobs) {worker : φ} {now : Nat}
    (reclaim : Allowed tm s (.work (.claim j.id worker now))) (later : Nat) :
    ¬ Allowed tm (apply tm s (.work (.claim j.id worker now))) (.ack j.id j.claims later) ∧
      ¬ Allowed tm (apply tm s (.work (.claim j.id worker now)))
        (.work (.fail j.id j.claims later)) := by
  have fenced := Job.reclaim_fences_old_owner valid inv.rows hj reclaim.2.2 () later
  exact ⟨fun h => fenced.2.1 h.2.2, fun h => fenced.2.2 h.2.2⟩

/-- A deleted webhook's deliveries are inert: nothing is enqueued for it, and
none of its deliveries can be claimed, renewed, recorded failed for a retry,
or recorded delivered. -/
theorem deleted_webhook_inert {s : State ω φ} {webhook : ω} (gone : webhook ∈ s.deleted)
    (event claim now : Nat) (worker : φ) :
    ¬ Allowed tm s (.enqueue webhook event) ∧
      ¬ Allowed tm s (.work (.claim (webhook, event) worker now)) ∧
      ¬ Allowed tm s (.work (.heartbeat (webhook, event) claim now)) ∧
      ¬ Allowed tm s (.work (.fail (webhook, event) claim now)) ∧
      ¬ Allowed tm s (.ack (webhook, event) claim now) := by
  refine ⟨fun h => h.1 gone, ?_, ?_, ?_, fun h => h.2.1 gone⟩ <;>
    (intro h; have := h.2.1; simp [activeFor, needsActive, gone] at this)

/-- A webhook, once deleted, stays deleted. -/
theorem deleted_forever {s t : State ω φ} (run : Star (Step tm) s t) {webhook : ω}
    (gone : webhook ∈ s.deleted) : webhook ∈ t.deleted := by
  induction run with
  | refl => exact gone
  | tail _ step ih =>
    obtain ⟨e, _, rfl⟩ := step
    cases e <;> first | exact ih | exact List.mem_cons_of_mem _ ih

/-! ## Every delivery has an exit -/

/-- A deleted webhook's delivery that is not terminal can be recorded failed
by a reaper, in one step. -/
theorem deleted_delivery_can_terminate {s : State ω φ} {j : Row ω φ} (hj : j ∈ s.jobs.jobs)
    (live : j.phase.terminal = false) (gone : j.id.1 ∈ s.deleted) :
    CanReach (Step tm)
      (fun t => ∃ j' ∈ t.jobs.jobs, j'.id = j.id ∧ j'.phase = .dead .abandoned) s := by
  refine CanReach.after ⟨.terminate j.id 0, ⟨gone, j, hj, rfl, by simp [live]⟩, rfl⟩
    (CanReach.now ⟨Job.abandonRow 0 j, Job.mem_update_of hj _, ?_, ?_⟩)
  · simp [Job.abandonRow, live]
  · simp [Job.abandonRow, live]

/-- A delivery of an active webhook that may be claimed can be delivered: a
claim, a POST, and the outcome. -/
theorem claimable_can_deliver {s : State ω φ} {j : Row ω φ} (hj : j ∈ s.jobs.jobs)
    (active : j.id.1 ∉ s.deleted) {now : Nat} (can : Job.claimable tm now j = true)
    (worker : φ) :
    CanReach (Step tm)
      (fun t => ∃ j' ∈ t.jobs.jobs, j'.id = j.id ∧ j'.phase = .succeeded ()) s := by
  let s₁ : State ω φ := apply tm s (.work (.claim j.id worker now))
  let s₂ : State ω φ := apply tm s₁ (.post j.id (j.claims + 1))
  have id₁ : (Job.claimRow tm worker now j).id = j.id := by simp [Job.claimRow, can]
  have own₁ : Job.owned (j.claims + 1) (Job.claimRow tm worker now j) = true := by
    simp [Job.claimRow, can, Job.owned]
  have in₁ : Job.claimRow tm worker now j ∈ s₁.jobs.jobs := Job.mem_update_of hj _
  have step₁ : Step tm s s₁ :=
    ⟨.work (.claim j.id worker now),
      ⟨rfl, by simp [activeFor, needsActive, active], j, hj, rfl, can⟩, rfl⟩
  have step₂ : Step tm s₁ s₂ :=
    ⟨.post j.id (j.claims + 1),
      ⟨_, in₁, id₁, by simp [granted, Job.claimRow, can]⟩, rfl⟩
  have step₃ : Step tm s₂ (apply tm s₂ (.ack j.id (j.claims + 1) now)) :=
    ⟨.ack j.id (j.claims + 1) now,
      ⟨List.mem_cons_self, active, _, in₁, id₁, own₁⟩, rfl⟩
  refine CanReach.after step₁ (CanReach.after step₂ (CanReach.after step₃ (CanReach.now
    ⟨Job.completeRow (j.claims + 1) () now (Job.claimRow tm worker now j), ?_, ?_, ?_⟩)))
  · exact id₁ ▸ Job.mem_update_of in₁ (Job.completeRow (j.claims + 1) () now)
  · simp [Job.completeRow, own₁, id₁]
  · simp [Job.completeRow, own₁]

/-- A claimed delivery reaches a terminal state without the worker that
claimed it: reclaimed and delivered while claims remain and the webhook is
active, recorded failed by a reaper when the claims have run out, and
terminated when the webhook is deleted. No delivery is left claimed by a
worker that is gone. -/
theorem claimed_can_exit {s : State ω φ} {j : Row ω φ} (hj : j ∈ s.jobs.jobs) {owner : φ}
    {expires : Nat} (claimed : j.phase = .claimed owner expires) (worker : φ) :
    CanReach (Step tm)
      (fun t => ∃ j' ∈ t.jobs.jobs, j'.id = j.id ∧ j'.phase.terminal = true) s := by
  by_cases gone : j.id.1 ∈ s.deleted
  · obtain ⟨t, run, j', hj', same, dead⟩ :=
      deleted_delivery_can_terminate (tm := tm) hj (by simp [claimed, Job.Phase.terminal]) gone
    exact ⟨t, run, j', hj', same, by simp [dead, Job.Phase.terminal]⟩
  · by_cases left : j.claims < tm.maxClaims
    · have can : Job.claimable tm expires j = true := by simp [Job.claimable, claimed, left]
      obtain ⟨t, run, j', hj', same, done⟩ := claimable_can_deliver hj gone can worker
      exact ⟨t, run, j', hj', same, by simp [done, Job.Phase.terminal]⟩
    · have out : Job.lapsedOut tm expires j = true := by
        simp only [Job.lapsedOut, claimed, Bool.and_eq_true, decide_eq_true_eq]
        exact ⟨Nat.le_refl _, Nat.le_of_not_lt left⟩
      refine CanReach.after
        ⟨.work (.lapse j.id expires), ⟨rfl, rfl, j, hj, rfl, out⟩, rfl⟩
        (CanReach.now ⟨Job.lapseRow tm expires j, Job.mem_update_of hj _, ?_, ?_⟩)
      · simp [Job.lapseRow, out]
      · simp [Job.lapseRow, out, Job.Phase.terminal]

/-! ## What a worker cannot do through its own steps -/

/-- Enqueueing, recording delivered, and terminating are not worker steps. A
raw job submit, completion, or abandon presented as worker work is refused
in every state: a delivery row is only created by `enqueue`, only recorded
delivered by `ack` (which requires the POST), and only terminated by
`terminate` (which requires the webhook to be deleted). -/
theorem work_cannot_bypass (tm : Job.Timing) (s : State ω φ) (delivery : ω × Nat) :
    (∀ claim now, ¬ Allowed tm s (.work (.complete delivery claim () now))) ∧
      (∀ now, ¬ Allowed tm s (.work (.abandon delivery now))) ∧
      ∀ needs, ¬ Allowed tm s (.work (.submit delivery () needs)) :=
  ⟨fun _ _ allowed => by simp [Allowed, workerStep] at allowed,
    fun _ allowed => by simp [Allowed, workerStep] at allowed,
    fun _ allowed => by simp [Allowed, workerStep] at allowed⟩

end Hub.Control.Webhook
