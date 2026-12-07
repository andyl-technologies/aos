import Hub.Control.Outbox
import Hub.Control.Subscription

/-!
# Retention of outbox events

`Hub.Control.Outbox` specifies how a mutation's outbox event is settled:
materialized into an audit record and delivery rows, or dead-lettered. It
keeps every row forever. This module specifies when an outbox row and its
delivery rows may be deleted, and proves that the deletion loses nothing
that is still needed. `Hub.Control.OutboxRetentionInvariant` holds the
invariant and the theorems; this module holds the protocol, its decision
procedure, and the three weaker rules it rejects.

## The rows

* An **outbox event** is identified by its mutation. It is `pending`, then
  either `materialized` (stamped with the materializer's clock) or `dead`
  (a dead letter, stamped with the reason and the time). A dead letter that
  an operator has looked at becomes `resolved`. The row records the audit
  discipline of its mutation (`Hub.Control.Outbox.Discipline`), when it was
  committed, and `openDeliveries`: how many of its delivery rows are not yet
  terminal.
* A **delivery row** is one (webhook, event) pair. It is open until the
  delivery worker records `delivered` or `failed`
  (`Hub.Control.Webhook`), and terminal from then on.
* The **audit log** is a separate table. Nothing here deletes from it;
  `Hub.Control.Audit` specifies its own retention.

## The steps

* `commit` inserts the event with its mutation, and the audit record under
  the inline discipline.
* `materialize` settles a pending event: the mark, the audit record under
  the derived discipline, one delivery row per receiver, and
  `openDeliveries` set to their number. The receivers are
  `Hub.Control.Subscription.liveReceivers` of the event, the set fixed when
  the event committed less the webhooks deleted since (`materializeFor`);
  they have no duplicates (`materializeFor_distinct`).
* `poison` dead-letters a pending event: the mark and the audit record, no
  delivery rows. Which events are poisoned (a malformed payload, attempts
  exhausted) is `Hub.Control.Outbox`'s concern; here any pending event may
  be.
* `finish` makes one open delivery row terminal and decrements the event's
  `openDeliveries` in the same transaction.
* `resolve` is an operator marking a dead letter as dealt with. It is the
  only way out of `dead`.
* `prune` deletes one event row and all of its delivery rows in one checked
  batch.
* `crash` loses nothing durable.

## When an event may be pruned

```text
 status         prunable when
 ------------   ---------------------------------------------------------
 pending        never
 materialized   openDeliveries = 0  and  materialized_at + retention <= now
 dead           never
 resolved       resolved_at + resolvedRetention <= now
```

**Never while pending.** Under the derived discipline the pending row is the
only source the mutation's audit record can be written from. Deleting it by
age loses the record for good (`pendingByAge_loses_audit`, `lost_forever`).
An outbox that is not draining must page someone; it must not be allowed to
erase its own backlog.

**Never with an open delivery.** A delivery worker's outcome write cites the
event; the subscriber has not been told. Deleting the event by age alone,
which is what the retention sweep does today, deletes the open delivery
with it or leaves it pointing at nothing (`ageOnly_drops_open_delivery`).

**Never a dead letter that nobody has resolved.** A dead letter is the
evidence that an event was not announced. Expiring it by age deletes that
evidence before anyone has seen it (`expiringDead_destroys_evidence`). It is
kept until `resolve`, however long that takes
(`Hub.Control.OutboxRetention.dead_kept`), and the count of unresolved dead
letters is the thing to alert on.

**Clocks.** `materialize` and `resolve` stamp their own clock and `prune`
compares against the pruner's. No safety property depends on those clocks
agreeing: skew only makes a row live a little longer or shorter than the
retention. The retention itself is for operators (inspecting what was
delivered) and is not a safety parameter.

## What backs each guard

`guards` lists them. Every guard of `prune` is a predicate on the event row
the statement deletes. "No open delivery row for this event" is a fact about
another table, and a `NOT EXISTS` subquery over it would be a snapshot read;
so it is not read from that table. It is the column `openDeliveries` on the
event row, which `materialize` sets and `finish` decrements in the same
transaction as the delivery row's outcome
(`UPDATE topology_event_outbox SET open_deliveries = open_deliveries - 1
WHERE event_id = ?`, checked for one row). `finish` and `prune` therefore
write the same row: whichever commits second re-evaluates its predicate on
the committed row, and a `finish` whose event has been pruned affects no row
and rolls back. `counted` in the invariant says the column equals the number
of open delivery rows. The column also keeps the guard correct if a later
feature reopens a terminal delivery (a manual redelivery), which would make
"no open delivery exists" a fact that can turn false.

## Theorems

* `Timing.standard_valid`: the deployed retentions satisfy the inequalities.
* `check_sound`, `check_complete`, `trace_reaches`: the decision accepts
  exactly the allowed steps and a replay takes only steps of the protocol.
* `guards_backed`: every guard is backed.
* `materializeFor_distinct`: the receivers chosen by subscription matching
  satisfy the materialize guard.
* `find_spec`: a row found by identity is in the outbox with that identity.
* `ageOnly_drops_open_delivery`: pruning a materialized event by age alone
  deletes an event whose delivery is still open.
* `pendingByAge_loses_audit`, `ids_of_map`, `lost_step`, `lost_forever`: pruning a pending event by age
  leaves a committed mutation with no event and no audit record, and no
  later step of any rule ever writes one.
* `expiringDead_destroys_evidence`: expiring dead letters by age deletes one
  in a run with no resolve step.

See `Hub.Control.OutboxRetentionInvariant` for the safety and exit theorems.
-/

namespace Hub.Control.OutboxRetention

open Hub.Control.Outbox (Discipline Reason Source AuditRow)

/-! ## Timing -/

/-- The retention constants, in seconds. -/
structure Timing where
  /-- How long a materialized event is kept after it was materialized. -/
  retention : Nat
  /-- How long a resolved dead letter is kept after it was resolved. -/
  resolvedRetention : Nat
  deriving DecidableEq, Repr

/-- The inequalities the retention policy rests on. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- A materialized event is kept for some time. -/
  retention_pos : 0 < tm.retention
  /-- A resolved dead letter is kept at least as long as an ordinary event. -/
  resolved_ge : tm.retention ≤ tm.resolvedRetention

/-- The deployed constants: 14 days for a materialized event, which is the
operational retention the sweep uses today, and 30 days for a resolved dead
letter. -/
def Timing.standard : Timing := ⟨14 * 86400, 30 * 86400⟩

/-- The deployed retentions satisfy the inequalities. -/
theorem Timing.standard_valid : Timing.standard.Valid :=
  ⟨by decide, by decide⟩

/-! ## State -/

/-- Where an outbox event is in its life. -/
inductive Status where
  /-- Committed with its mutation, not yet settled. -/
  | pending
  /-- Settled: audit record and delivery rows written, at this time on the
  materializer's clock. -/
  | materialized (at_ : Nat)
  /-- Settled as a dead letter, with the reason and the time: audit record
  written, no delivery rows. -/
  | dead (reason : Reason) (at_ : Nat)
  /-- A dead letter an operator has resolved, at this time on the operator's
  clock. -/
  | resolved (at_ : Nat)
  deriving DecidableEq, Repr

/-- One outbox row. -/
structure Entry where
  /-- The event's identity, which is the identity of its mutation. -/
  id : Nat
  /-- Which transaction writes the mutation's audit record. -/
  discipline : Discipline
  /-- When the mutation committed, on the committer's clock. -/
  created : Nat
  /-- Where the event is in its life. -/
  status : Status
  /-- How many of the event's delivery rows are not terminal. -/
  openDeliveries : Nat
  deriving DecidableEq, Repr

/-- How a delivery ended. -/
inductive Outcome where
  /-- The subscriber acknowledged it. -/
  | delivered
  /-- Its attempts ran out, or its webhook was deleted. -/
  | failed
  deriving DecidableEq, Repr

/-- One webhook delivery row. -/
structure Delivery (ω : Type) where
  /-- The webhook to deliver to. -/
  webhook : ω
  /-- The outbox event to deliver. -/
  event : Nat
  /-- How the delivery ended, once it is terminal. -/
  outcome : Option Outcome
  deriving DecidableEq, Repr

/-- The outbox, the audit log, and the delivery rows. -/
structure State (ω : Type) where
  /-- The next mutation identity. Every identity below it is a committed
  mutation. -/
  next : Nat
  /-- The outbox rows, oldest first. -/
  outbox : List Entry
  /-- The audit log, newest first. It is not pruned here. -/
  audit : List AuditRow
  /-- The delivery rows, oldest first. -/
  deliveries : List (Delivery ω)

/-- Nothing committed. -/
def State.initial {ω : Type} : State ω :=
  { next := 0, outbox := [], audit := [], deliveries := [] }

/-- One step of a mutating transaction, a drainer, a delivery worker, an
operator, or the pruner. Each clock reading is the reading of the actor
taking the step. -/
inductive Event (ω : Type) where
  /-- A durable mutation commits, inserting its outbox event and, under the
  inline discipline, its audit record. -/
  | commit (discipline : Discipline) (now : Nat)
  /-- A drainer materializes a pending event for a list of receivers. -/
  | materialize (id now : Nat) (receivers : List ω)
  /-- A drainer dead-letters a pending event. -/
  | poison (id : Nat) (reason : Reason) (now : Nat)
  /-- A delivery worker, or the reaper of a deleted webhook's deliveries,
  records the outcome of one open delivery row. -/
  | finish (webhook : ω) (id : Nat) (outcome : Outcome)
  /-- An operator resolves a dead letter. -/
  | resolve (id now : Nat)
  /-- The pruner deletes an event row and its delivery rows. -/
  | prune (id now : Nat)
  /-- A process stops. Nothing durable changes. -/
  | crash

variable {ω : Type} [DecidableEq ω]

/-! ## Guards and effects -/

/-- The row with an identity, if any. -/
def State.find (s : State ω) (id : Nat) : Option Entry :=
  s.outbox.find? fun e => decide (e.id = id)

/-- Whether an event is pending. -/
def isPending (e : Entry) : Bool :=
  decide (e.status = .pending)

/-- Whether an event is an unresolved dead letter. -/
def isDead (e : Entry) : Bool :=
  match e.status with
  | .dead _ _ => true
  | _ => false

/-- **The retention rule.** Whether the pruner, reading `now` on its own
clock, may delete an event: a materialized event with no open delivery whose
retention has passed, or a resolved dead letter whose retention has passed.
Every term reads the event row alone. -/
def prunable (tm : Timing) (now : Nat) (e : Entry) : Bool :=
  match e.status with
  | .pending => false
  | .materialized at_ => decide (e.openDeliveries = 0) && decide (at_ + tm.retention ≤ now)
  | .dead _ _ => false
  | .resolved at_ => decide (at_ + tm.resolvedRetention ≤ now)

/-- Whether a delivery row is the open row of a (webhook, event) pair. -/
def isOpen (webhook : ω) (id : Nat) (d : Delivery ω) : Bool :=
  decide (d.webhook = webhook) && decide (d.event = id) && d.outcome.isNone

/-- Whether a delivery row is an open row of an event. -/
def openFor (id : Nat) (d : Delivery ω) : Bool :=
  decide (d.event = id) && d.outcome.isNone

/-- When a step may happen, given the rule the pruner applies. The
specification's rule is `prunable`; the counterexamples substitute weaker
ones. -/
def AllowedWith (rule : Nat → Entry → Bool) (s : State ω) : Event ω → Prop
  | .commit _ _ => True
  | .materialize id _ receivers => (s.find id).any isPending = true ∧ receivers.Nodup
  | .poison id _ _ => (s.find id).any isPending = true
  | .finish webhook id _ => s.deliveries.any (isOpen webhook id) = true
  | .resolve id _ => (s.find id).any isDead = true
  | .prune id now => (s.find id).any (rule now) = true
  | .crash => True

/-- When a step may happen. -/
def Allowed (tm : Timing) (s : State ω) (e : Event ω) : Prop :=
  AllowedWith (prunable tm) s e

/-- Whether a step is allowed under a rule is decided by evaluating its
guard. -/
instance (rule : Nat → Entry → Bool) (s : State ω) (e : Event ω) :
    Decidable (AllowedWith rule s e) := by
  cases e <;> unfold AllowedWith <;> infer_instance

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (tm : Timing) (s : State ω) (e : Event ω) : Decidable (Allowed tm s e) := by
  unfold Allowed
  infer_instance

/-- A row settled with a status and a count of open deliveries, if it is the
row named. -/
def mark (id : Nat) (status : Status) (openDeliveries : Nat) (e : Entry) : Entry :=
  if e.id = id then { e with status := status, openDeliveries := openDeliveries } else e

/-- A row with its status replaced, if it is the row named. -/
def restatus (id : Nat) (status : Status) (e : Entry) : Entry :=
  if e.id = id then { e with status := status } else e

/-- A row with one fewer open delivery, if it is the row named. -/
def decrement (id : Nat) (e : Entry) : Entry :=
  if e.id = id then { e with openDeliveries := e.openDeliveries - 1 } else e

/-- A delivery row with its outcome recorded, if it is the open row of the
pair named. -/
def conclude (webhook : ω) (id : Nat) (outcome : Outcome) (d : Delivery ω) : Delivery ω :=
  if isOpen webhook id d then { d with outcome := some outcome } else d

/-- The state after one pending event is settled: the mark with the number
of delivery rows, the audit record under the derived discipline, and one
open delivery row per receiver. -/
def settle (s : State ω) (e : Entry) (status : Status) (source : Source) (receivers : List ω) :
    State ω :=
  { s with
    outbox := s.outbox.map (mark e.id status receivers.length)
    audit := if e.discipline = .derived then ⟨e.id, source⟩ :: s.audit else s.audit
    deliveries := s.deliveries ++ receivers.map fun w => ⟨w, e.id, none⟩ }

/-- What a step does. -/
def apply (s : State ω) : Event ω → State ω
  | .commit discipline now =>
    { s with
      next := s.next + 1
      outbox := s.outbox ++ [⟨s.next, discipline, now, .pending, 0⟩]
      audit := if discipline = .inline then ⟨s.next, .inline⟩ :: s.audit else s.audit }
  | .materialize id now receivers =>
    match s.find id with
    | none => s
    | some e => settle s e (.materialized now) .derived receivers
  | .poison id reason now =>
    match s.find id with
    | none => s
    | some e => settle s e (.dead reason now) .deadLetter []
  | .finish webhook id outcome =>
    { s with
      outbox := s.outbox.map (decrement id)
      deliveries := s.deliveries.map (conclude webhook id outcome) }
  | .resolve id now => { s with outbox := s.outbox.map (restatus id (.resolved now)) }
  | .prune id _ =>
    { s with
      outbox := s.outbox.filter fun e => decide (e.id ≠ id)
      deliveries := s.deliveries.filter fun d => decide (d.event ≠ id) }
  | .crash => s

/-- One step of the system: any actor takes any step it is allowed. -/
def Step (tm : Timing) (s t : State ω) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply s e

/-- The materialize step a drainer takes for an event under subscription
matching: its receivers are the live receivers of the event, the webhooks
whose subscription covered the event when it committed and that have not
been deleted since. -/
def materializeFor {σ κ : Type} [DecidableEq σ] [DecidableEq κ] (deleted : List ω)
    (log : List (Subscription.Row σ κ ω)) (e : Subscription.Emitted σ κ) (now : Nat) : Event ω :=
  .materialize e.seq now (Subscription.liveReceivers deleted log e)

/-- The receivers chosen by subscription matching have no duplicates, so the
materialize step built from them is allowed whenever the event is pending. -/
theorem materializeFor_distinct {σ κ : Type} [DecidableEq σ] [DecidableEq κ] (deleted : List ω)
    (log : List (Subscription.Row σ κ ω)) (e : Subscription.Emitted σ κ) :
    (Subscription.liveReceivers deleted log e).Nodup :=
  List.nodup_iff_pairwise_ne.mpr (Subscription.liveReceivers_distinct deleted log e)

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- No event has this identity. It was never committed, or it was pruned. -/
  | noSuchEvent
  /-- Materialize, poison: the event is already settled. -/
  | alreadySettled
  /-- Materialize: a webhook is listed twice. -/
  | duplicateReceiver
  /-- Finish: the (webhook, event) pair has no open delivery row. -/
  | noOpenDelivery
  /-- Resolve: the event is not an unresolved dead letter. -/
  | notDeadLetter
  /-- Prune: the event is pending. A pending event is never pruned. -/
  | stillPending
  /-- Prune: the event is a dead letter nobody has resolved. -/
  | deadLetterUnresolved
  /-- Prune: the event has a delivery row that is not terminal. -/
  | deliveriesOpen
  /-- Prune: the retention has not passed by the pruner's clock. -/
  | retentionNotPassed
  deriving DecidableEq, Repr

/-- The reason a prune of a row is refused. -/
def pruneReason (e : Entry) : Refusal :=
  match e.status with
  | .pending => .stillPending
  | .dead _ _ => .deadLetterUnresolved
  | .materialized _ => if e.openDeliveries = 0 then .retentionNotPassed else .deliveriesOpen
  | .resolved _ => .retentionNotPassed

/-- The reason a refused step is refused. -/
def reason (s : State ω) : Event ω → Refusal
  | .materialize id _ _ =>
    match s.find id with
    | none => .noSuchEvent
    | some e => if isPending e then .duplicateReceiver else .alreadySettled
  | .poison id _ _ =>
    match s.find id with
    | none => .noSuchEvent
    | some _ => .alreadySettled
  | .finish _ _ _ => .noOpenDelivery
  | .resolve id _ =>
    match s.find id with
    | none => .noSuchEvent
    | some _ => .notDeadLetter
  | .prune id _ =>
    match s.find id with
    | none => .noSuchEvent
    | some e => pruneReason e
  | _ => .noSuchEvent

/-- Decides whether a step is allowed, and says why not. -/
def check (tm : Timing) (s : State ω) (e : Event ω) : Except Refusal Unit :=
  if Allowed tm s e then .ok () else .error (reason s e)

variable {tm : Timing}

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State ω} {e : Event ω} (accepted : check tm s e = .ok ()) :
    Allowed tm s e := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {s : State ω} {e : Event ω} (allowed : Allowed tm s e) :
    check tm s e = .ok () := by
  simp [check, allowed]

/-- Replays steps, recording for each whether it was accepted. A refused step
changes nothing and the replay continues. -/
def trace (tm : Timing) (s : State ω) : List (Event ω) → List (Except Refusal Unit) × State ω
  | [] => ([], s)
  | e :: rest =>
    match check tm s e with
    | .ok () => (.ok () :: (trace tm (apply s e) rest).1, (trace tm (apply s e) rest).2)
    | .error why => (.error why :: (trace tm s rest).1, (trace tm s rest).2)

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches :
    ∀ (events : List (Event ω)) (s : State ω), Star (Step tm) s (trace tm s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches rest _)
    · exact trace_reaches rest s

omit [DecidableEq ω] in
/-- A row found by identity is in the outbox and has that identity. -/
theorem find_spec {s : State ω} {id : Nat} {e : Entry} (found : s.find id = some e) :
    e ∈ s.outbox ∧ e.id = id := by
  simp only [State.find] at found
  exact ⟨List.mem_of_find?_eq_some found, by simpa using List.find?_some found⟩

/-! ## What backs each guard -/

open Hub.Sql in
/-- The guards of the retention transactions. -/
def guards : List GuardDecl :=
  [ { transition := "commit", guard := "the outbox event is inserted (one row affected)",
      backing := .uniqueKey, row := "topology_event_outbox (event_id), checked insert" },
    { transition := "materialize", guard := "the event is pending",
      backing := .compareAndSwap,
      row := "topology_event_outbox (materialized_at IS NULL AND dead_at IS NULL)" },
    { transition := "materialize", guard := "no delivery row exists for (webhook, event)",
      backing := .uniqueKey, row := "webhook_deliveries (webhook_id, outbox_event_id)" },
    { transition := "poison", guard := "the event is pending",
      backing := .compareAndSwap,
      row := "topology_event_outbox (materialized_at IS NULL AND dead_at IS NULL)" },
    { transition := "finish", guard := "the delivery row is open",
      backing := .compareAndSwap, row := "webhook_deliveries (status = 'pending', claim)" },
    { transition := "finish", guard := "the event row exists and is decremented",
      backing := .compareAndSwap,
      row := "topology_event_outbox (open_deliveries), checked for one row" },
    { transition := "resolve", guard := "the event is an unresolved dead letter",
      backing := .compareAndSwap,
      row := "topology_event_outbox (dead_at IS NOT NULL AND resolved_at IS NULL)" },
    { transition := "prune", guard := "the event is materialized or resolved, past its retention",
      backing := .compareAndSwap,
      row := "topology_event_outbox (materialized_at, resolved_at), row deleted" },
    { transition := "prune", guard := "no delivery row of the event is open",
      backing := .sharedGuardRow,
      row := "topology_event_outbox (open_deliveries = 0), written by every finish" } ]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

/-! ## Weaker rules, and what each loses -/

/-- One step under a pruning rule. -/
def StepWith (rule : Nat → Entry → Bool) (s t : State ω) : Prop :=
  ∃ e, AllowedWith rule s e ∧ t = apply s e

/-- One step under a pruning rule that is not a resolve of the event named. -/
def StepExceptWith (rule : Nat → Entry → Bool) (id : Nat) (s t : State ω) : Prop :=
  ∃ e, AllowedWith rule s e ∧ (∀ now, e ≠ .resolve id now) ∧ t = apply s e

/-- The rule of today's sweep: a materialized event is deleted once its
retention has passed, whatever its deliveries are doing. -/
def ageOnly (tm : Timing) (now : Nat) (e : Entry) : Bool :=
  match e.status with
  | .materialized at_ => decide (at_ + tm.retention ≤ now)
  | .resolved at_ => decide (at_ + tm.resolvedRetention ≤ now)
  | _ => false

/-- A rule that also deletes any event, pending included, once it is older
than the retention. -/
def pendingByAge (tm : Timing) (now : Nat) (e : Entry) : Bool :=
  prunable tm now e || decide (e.created + tm.retention ≤ now)

/-- A rule that also expires a dead letter once it has been dead for the
retention, resolved or not. -/
def expiringDead (tm : Timing) (now : Nat) (e : Entry) : Bool :=
  prunable tm now e ||
    match e.status with
    | .dead _ at_ => decide (at_ + tm.resolvedRetention ≤ now)
    | _ => false

/-- Event 0 is materialized at time 10 for webhook 7, whose endpoint is
down. The delivery is still open fourteen days later. -/
def owed : State Nat :=
  apply (apply State.initial (.commit .derived 0)) (.materialize 0 10 [7])

/-- **Pruning by age alone deletes an open delivery.** Under the sweep's rule
a reachable state has an open delivery row for webhook 7, the prune of its
event is allowed, and after it neither the event nor any delivery row is
left: webhook 7 was never told and nothing records that. Where the delete
does not cascade, as today, the open row is left citing an event that no
longer exists and the worker's outcome write has nothing to refer to. -/
theorem ageOnly_drops_open_delivery :
    Star (StepWith (ageOnly Timing.standard)) (State.initial : State Nat) owed ∧
      (⟨7, 0, none⟩ : Delivery Nat) ∈ owed.deliveries ∧
      AllowedWith (ageOnly Timing.standard) owed (.prune 0 (10 + Timing.standard.retention)) ∧
      (apply owed (.prune 0 (10 + Timing.standard.retention))).outbox = [] ∧
      (apply owed (.prune 0 (10 + Timing.standard.retention))).deliveries = [] :=
  ⟨Star.head ⟨.commit .derived 0, trivial, rfl⟩
      (Star.single ⟨.materialize 0 10 [7], by decide, rfl⟩),
    by decide, by decide, by decide, by decide⟩

/-- A derived mutation commits at time 0, the drainer is down for fourteen
days, and the pruner deletes the pending event. -/
def unaudited : State Nat :=
  apply (apply State.initial (.commit .derived 0)) (.prune 0 Timing.standard.retention)

/-- A committed mutation with no outbox row and no audit record. -/
def Lost (m : Nat) (s : State ω) : Prop :=
  m < s.next ∧ (∀ e ∈ s.outbox, e.id ≠ m) ∧ ∀ r ∈ s.audit, r.mutation ≠ m

/-- **Pruning a pending event loses its audit record.** Under a rule that
prunes by age whatever the status, a reachable state has a committed
mutation with neither an event nor an audit record. -/
theorem pendingByAge_loses_audit :
    Star (StepWith (pendingByAge Timing.standard)) (State.initial : State Nat) unaudited ∧
      Lost 0 unaudited :=
  ⟨Star.head ⟨.commit .derived 0, trivial, rfl⟩
      (Star.single ⟨.prune 0 Timing.standard.retention, by decide, rfl⟩),
    by decide, by decide, by decide⟩

omit [DecidableEq ω] in
/-- Mapping rows through a function that keeps identities yields no new
identity. -/
theorem ids_of_map {f : Entry → Entry} (keeps : ∀ e, (f e).id = e.id) {l : List Entry} {m : Nat}
    (absent : ∀ e ∈ l, e.id ≠ m) : ∀ e ∈ l.map f, e.id ≠ m := by
  intro e' he'
  obtain ⟨e, he, rfl⟩ := List.mem_map.mp he'
  rw [keeps]
  exact absent e he

/-- Once lost, an audit record stays lost after any step whatever: every
step that writes an audit record writes it for the mutation committing now
or for an event row that exists. -/
theorem lost_step {s : State ω} {m : Nat} (lost : Lost m s) (ev : Event ω) :
    Lost m (apply s ev) := by
  obtain ⟨committed, absent, unaudited⟩ := lost
  have marked : ∀ id status n, ∀ e ∈ s.outbox.map (mark id status n), e.id ≠ m :=
    fun id status n => ids_of_map (fun e => by simp only [mark]; split <;> rfl) absent
  have settled : ∀ e ∈ s.outbox, ∀ status source receivers,
      Lost m (settle s e status source receivers) := by
    intro e he status source receivers
    refine ⟨committed, marked _ _ _, fun r hr => ?_⟩
    simp only [settle] at hr
    split at hr
    · rcases List.mem_cons.mp hr with rfl | hr
      · exact absent e he
      · exact unaudited r hr
    · exact unaudited r hr
  cases ev with
  | commit discipline now =>
    refine ⟨Nat.lt_succ_of_lt committed, ?_, ?_⟩
    · intro e he
      rcases List.mem_append.mp he with he | he
      · exact absent e he
      · rw [List.mem_singleton.mp he]
        exact Nat.ne_of_gt committed
    · intro r hr
      simp only [apply] at hr
      split at hr
      · rcases List.mem_cons.mp hr with rfl | hr
        · exact Nat.ne_of_gt committed
        · exact unaudited r hr
      · exact unaudited r hr
  | materialize id now receivers =>
    simp only [apply]
    cases found : s.find id with
    | none => exact ⟨committed, absent, unaudited⟩
    | some e => exact settled e (find_spec found).1 _ _ _
  | poison id why now =>
    simp only [apply]
    cases found : s.find id with
    | none => exact ⟨committed, absent, unaudited⟩
    | some e => exact settled e (find_spec found).1 _ _ _
  | finish webhook id outcome =>
    exact ⟨committed, ids_of_map (fun e => by simp only [decrement]; split <;> rfl) absent,
      unaudited⟩
  | resolve id now =>
    exact ⟨committed, ids_of_map (fun e => by simp only [restatus]; split <;> rfl) absent,
      unaudited⟩
  | prune id now =>
    exact ⟨committed, fun e he => absent e (List.mem_filter.mp he).1, unaudited⟩
  | crash => exact ⟨committed, absent, unaudited⟩

/-- **The loss is permanent.** From a state where a committed mutation has no
event and no audit record, no run under any pruning rule ever gives it one. -/
theorem lost_forever {rule : Nat → Entry → Bool} {s t : State ω} {m : Nat}
    (run : Star (StepWith rule) s t) (lost : Lost m s) : Lost m t := by
  refine Star.invariant (inv := Lost m) ?_ run lost
  rintro u v lost ⟨ev, -, rfl⟩
  exact lost_step lost ev

/-- Event 0 is dead-lettered at time 5 and nobody looks at it for thirty
days. -/
def forgotten : State Nat :=
  apply (apply (apply State.initial (.commit .derived 0)) (.poison 0 .malformed 5))
    (.prune 0 (5 + Timing.standard.resolvedRetention))

/-- **Expiring dead letters destroys the evidence.** Under a rule that
expires dead letters by age, a run with no resolve step deletes the dead
letter: nothing in the outbox says event 0 was never announced. -/
theorem expiringDead_destroys_evidence :
    Star (StepExceptWith (expiringDead Timing.standard) 0) (State.initial : State Nat) forgotten ∧
      forgotten.outbox = [] := by
  refine ⟨Star.head ⟨.commit .derived 0, trivial, ?_, rfl⟩
      (Star.head ⟨.poison 0 .malformed 5, by decide, ?_, rfl⟩
        (Star.single ⟨.prune 0 (5 + Timing.standard.resolvedRetention), by decide, ?_, rfl⟩)),
    by decide⟩ <;>
    (intro now h; cases h)

end Hub.Control.OutboxRetention
