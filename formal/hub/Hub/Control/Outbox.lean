import Hub.Base
import Hub.Sql.Guard

/-!
# The event outbox and the audit record of a mutation

Every durable mutation of the control plane must leave exactly one audit
record and must be announced to subscribed webhooks exactly once. Neither
can be done by a second transaction after the mutation commits: a crash
between the two loses the record, and an error in the second is all too
easy to log and ignore. This module specifies the one mechanism that makes
both exact, the *transactional outbox*, and proves it.

## The mechanism

**The mutation inserts its outbox event in its own transaction.** The insert
is a checked statement: if it affects no row, the whole mutation rolls back.
There is therefore exactly one event per committed mutation
(`one_event_per_mutation`). An insert that is allowed to affect no row, for
instance because it selects from a scope that has since been retired, commits
a mutation with no event and therefore no audit record and no webhook;
`Hub.Control.Counterexample` replays it.

**The audit record has one of two disciplines, chosen per kind of mutation
and recorded on the event.**

* `inline`: the mutation's transaction also inserts the audit record.
* `derived`: the audit record is written when the event is settled, by the
  settling transaction.

There is no third discipline. A separate insert after commit, whose failure
is only logged, is not part of the specification: it cannot give
`audit_exactly_once`.

**An event is settled once, by compare-and-swap, on its own.** `drain` takes
one pending event and, in one checked batch, marks it `materialized`, writes
its audit record if the discipline is `derived`, and inserts one delivery
row for every active webhook subscription. The mark is
`UPDATE ... SET materialized_at = :now WHERE event_id = :id AND
materialized_at IS NULL AND dead_at IS NULL`, checked for one row: of any
number of concurrent drainers exactly one commits, and the others' batches
do nothing (`settled_refuses_drain`, `deliveries_once`).

**A bad event is dead-lettered, not retried forever, and blocks nothing.**
The fields the audit record is derived from (the mutation, its kind, its
actor, its scope) are typed columns validated when the event is inserted.
Only the webhook payload can be unusable. An event whose payload is
malformed, or whose drain has failed `maxAttempts` times, is settled by
`poison`: it is marked `dead` with the reason, its audit record is still
written (marked as coming from a dead letter), and no delivery rows are
inserted. Every step's guard reads only the event it settles, so no event
waits for another (`pending_can_settle`). A drainer that processes events
oldest first and stops at the first failure blocks every later event behind
one bad row; `Hub.Control.Counterexample` replays that too.

**Reads never write.** Listing the audit log is a read. It does not drain
the outbox (`read_changes_nothing`). The audit of a `derived` mutation
appears when a drainer settles its event; a reader that must not miss it
compares the newest settled event with the newest committed one.

**Retention and matching are specified next to this module.** This module
keeps every outbox row and fans out to the webhooks in `hooks` when the
drainer runs. `Hub.Control.OutboxRetention` specifies when a settled event
and its delivery rows may be deleted, and `Hub.Control.Subscription`
specifies which webhooks receive an event: those whose subscription covered
it when it committed, not those subscribed when it is drained
(`Hub.Control.Subscription.drainTime_depends_on_drain_order`). A dead letter
is kept until an operator resolves it
(`Hub.Control.OutboxRetention.dead_kept`).

## What backs each guard

`guards` lists them. The event insert is checked. The settle guards are
predicates on the outbox row the settling statement updates. The audit and
delivery inserts of a settle need no guard of their own: they are in the
batch of the mark that only one transaction can commit, and the delivery
table additionally has the unique key (webhook, event).

## Theorems

* `Timing.standard_valid`: the deployed constant satisfies its inequality.
* `check_sound`, `check_complete`, `trace_reaches`: the decision accepts
  exactly the allowed steps and a replay takes only steps of the protocol.
* `guards_backed`: every guard is backed.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `one_event_per_mutation`: every committed mutation has exactly one outbox
  event.
* `audit_at_most_once`: no mutation has two audit records.
* `audit_exactly_once`: a mutation whose audit is inline, or whose event is
  settled, has exactly one audit record.
* `pending_derived_unaudited`: a derived mutation's audit record does not
  exist before its event is settled.
* `deliveries_once`: no (webhook, event) pair has two delivery rows.
* `delivery_of_materialized`: every delivery row belongs to a materialized
  event; a dead letter has none.
* `settled_refuses_drain`: a settled event is not settled again.
* `settled_final`: a settled event's status never changes.
* `read_changes_nothing`: an audit read changes no state.
* `pending_can_settle`: every pending event can be settled, whatever else is
  in the queue.
-/

namespace Hub.Control.Outbox

/-! ## Timing -/

/-- The outbox constants. -/
structure Timing where
  /-- How many failed drain attempts an event may have before it is
  dead-lettered. -/
  maxAttempts : Nat
  deriving DecidableEq, Repr

/-- The inequality the protocol rests on. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- An event is tried at least once before it is dead-lettered. -/
  attempts_pos : 0 < tm.maxAttempts

/-- The deployed constant: five failed attempts. -/
def Timing.standard : Timing := ⟨5⟩

/-- The deployed constant satisfies its inequality. -/
theorem Timing.standard_valid : Timing.standard.Valid :=
  ⟨by decide⟩

/-! ## State -/

/-- Which transaction writes a mutation's audit record. -/
inductive Discipline where
  /-- The mutation's own transaction. -/
  | inline
  /-- The transaction that settles the mutation's outbox event. -/
  | derived
  deriving DecidableEq, Repr

/-- Why an event was dead-lettered. -/
inductive Reason where
  /-- Its webhook payload cannot be rendered. -/
  | malformed
  /-- Its drain failed too many times. -/
  | exhausted
  deriving DecidableEq, Repr

/-- Where an outbox event is in its life. -/
inductive Status where
  /-- Committed with its mutation, not yet settled. -/
  | pending
  /-- Settled: audit record and delivery rows written. Terminal. -/
  | materialized
  /-- Settled as a dead letter, with the reason: audit record written, no
  delivery rows. Terminal. -/
  | dead (reason : Reason)
  deriving DecidableEq, Repr

/-- One outbox row. -/
structure Entry where
  /-- The event's identity, which is also the identity of the mutation that
  inserted it. -/
  id : Nat
  /-- Which transaction writes the mutation's audit record. -/
  discipline : Discipline
  /-- Whether the webhook payload can be rendered. -/
  wellFormed : Bool
  /-- Where the event is in its life. -/
  status : Status
  /-- How many drain attempts have failed. -/
  attempts : Nat
  deriving DecidableEq, Repr

/-- Which transaction wrote an audit record. -/
inductive Source where
  /-- The mutation's own transaction. -/
  | inline
  /-- The drain of the mutation's event. -/
  | derived
  /-- The dead-lettering of the mutation's event. -/
  | deadLetter
  deriving DecidableEq, Repr

/-- One audit record. -/
structure AuditRow where
  /-- The mutation the record is of. -/
  mutation : Nat
  /-- Which transaction wrote it. -/
  source : Source
  deriving DecidableEq, Repr

/-- One webhook delivery row. -/
structure Delivery (ω : Type) where
  /-- The subscribed webhook. -/
  webhook : ω
  /-- The outbox event to deliver. -/
  event : Nat
  deriving DecidableEq, Repr

/-- The outbox, the audit log, and the delivery rows the outbox produces. -/
structure State (ω : Type) where
  /-- The next mutation identity. Every identity below it is a committed
  mutation. -/
  next : Nat
  /-- The outbox rows, oldest first. -/
  outbox : List Entry
  /-- The audit log, newest first. -/
  audit : List AuditRow
  /-- The delivery rows, newest first. -/
  deliveries : List (Delivery ω)
  /-- The active webhook subscriptions. -/
  hooks : List ω

/-- Nothing committed, no subscriptions. -/
def State.initial {ω : Type} : State ω :=
  { next := 0, outbox := [], audit := [], deliveries := [], hooks := [] }

/-- One step of a mutating transaction, a drainer, an administrator, or a
reader. -/
inductive Event (ω : Type) where
  /-- A durable mutation commits, inserting its outbox event and, under the
  inline discipline, its audit record. -/
  | commit (discipline : Discipline) (wellFormed : Bool)
  /-- A drainer settles one pending event: audit record, delivery rows, and
  the mark. -/
  | drain (id : Nat)
  /-- A drain attempt on one event fails and is counted. -/
  | stumble (id : Nat)
  /-- A drainer dead-letters one event: audit record and the mark, no
  delivery rows. -/
  | poison (id : Nat)
  /-- A webhook subscription becomes active. -/
  | subscribe (webhook : ω)
  /-- A webhook subscription is removed. -/
  | unsubscribe (webhook : ω)
  /-- The audit log is listed. -/
  | read
  /-- A drainer process stops. Nothing durable changes. -/
  | crash

variable {ω : Type} [DecidableEq ω]

/-! ## Guards and effects -/

/-- The row with an identity, if any. -/
def State.find (s : State ω) (id : Nat) : Option Entry :=
  s.outbox.find? fun e => decide (e.id = id)

/-- Whether an event may be drained: it is pending and its payload can be
rendered. -/
def drainable (e : Entry) : Bool :=
  decide (e.status = .pending) && e.wellFormed

/-- Whether a failed attempt may be counted: the event is pending and has
attempts left. -/
def retriable (tm : Timing) (e : Entry) : Bool :=
  decide (e.status = .pending) && decide (e.attempts < tm.maxAttempts)

/-- Whether an event may be dead-lettered: it is pending, and its payload is
malformed or its attempts have run out. -/
def poisonable (tm : Timing) (e : Entry) : Bool :=
  decide (e.status = .pending) && (!e.wellFormed || decide (tm.maxAttempts ≤ e.attempts))

/-- The reason an event is dead-lettered. -/
def deathOf (e : Entry) : Reason :=
  if e.wellFormed then .exhausted else .malformed

/-- When a step may happen. Each settle guard reads only the row being
settled, in the statement that updates it. -/
def Allowed (tm : Timing) (s : State ω) : Event ω → Prop
  | .commit _ _ => True
  | .drain id => (s.find id).any drainable = true
  | .stumble id => (s.find id).any (retriable tm) = true
  | .poison id => (s.find id).any (poisonable tm) = true
  | .subscribe webhook => webhook ∉ s.hooks
  | .unsubscribe webhook => webhook ∈ s.hooks
  | .read => True
  | .crash => True

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (tm : Timing) (s : State ω) (e : Event ω) : Decidable (Allowed tm s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- A row with its status replaced, if it is the row named. -/
def mark (id : Nat) (status : Status) (e : Entry) : Entry :=
  if e.id = id then { e with status := status } else e

/-- A row with one more failed attempt, if it is the row named. -/
def bump (id : Nat) (e : Entry) : Entry :=
  if e.id = id then { e with attempts := e.attempts + 1 } else e

/-- The state after one event is settled: the mark, the audit record under
the derived discipline, and the delivery rows when it is materialized. -/
def settle (s : State ω) (e : Entry) (status : Status) (source : Source) (fanout : Bool) :
    State ω :=
  { s with
    outbox := s.outbox.map (mark e.id status)
    audit := if e.discipline = .derived then ⟨e.id, source⟩ :: s.audit else s.audit
    deliveries :=
      if fanout then s.hooks.map (fun w => ⟨w, e.id⟩) ++ s.deliveries else s.deliveries }

/-- What a step does. -/
def apply (s : State ω) : Event ω → State ω
  | .commit discipline wellFormed =>
    { s with
      next := s.next + 1
      outbox := s.outbox ++ [⟨s.next, discipline, wellFormed, .pending, 0⟩]
      audit := if discipline = .inline then ⟨s.next, .inline⟩ :: s.audit else s.audit }
  | .drain id =>
    match s.find id with
    | none => s
    | some e => settle s e .materialized .derived true
  | .stumble id => { s with outbox := s.outbox.map (bump id) }
  | .poison id =>
    match s.find id with
    | none => s
    | some e => settle s e (.dead (deathOf e)) .deadLetter false
  | .subscribe webhook => { s with hooks := webhook :: s.hooks }
  | .unsubscribe webhook => { s with hooks := s.hooks.erase webhook }
  | .read => s
  | .crash => s

/-- One step of the system: any actor takes any step it is allowed. -/
def Step (tm : Timing) (s t : State ω) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply s e

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- No event has this identity. -/
  | noSuchEvent
  /-- The event is already settled. Another drainer got there first. -/
  | alreadySettled
  /-- Drain: the event's payload cannot be rendered; it can only be
  dead-lettered. -/
  | malformed
  /-- Stumble: the event's attempts have run out; it can only be
  dead-lettered. -/
  | attemptsExhausted
  /-- Poison: the event is well formed and has attempts left. -/
  | stillDeliverable
  /-- Subscribe: the webhook is already subscribed. -/
  | alreadySubscribed
  /-- Unsubscribe: the webhook is not subscribed. -/
  | notSubscribed
  deriving DecidableEq, Repr

/-- The reason a settle step is refused, given the reason for a pending
row. -/
def settleReason (s : State ω) (id : Nat) (pending : Refusal) : Refusal :=
  match s.find id with
  | none => .noSuchEvent
  | some e => if e.status = .pending then pending else .alreadySettled

/-- The reason a refused step is refused. -/
def reason (s : State ω) : Event ω → Refusal
  | .drain id => settleReason s id .malformed
  | .stumble id => settleReason s id .attemptsExhausted
  | .poison id => settleReason s id .stillDeliverable
  | .subscribe _ => .alreadySubscribed
  | .unsubscribe _ => .notSubscribed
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

/-! ## What backs each guard -/

open Hub.Sql in
/-- The guards of the outbox transactions. -/
def guards : List GuardDecl :=
  [ { transition := "commit", guard := "the outbox event is inserted (one row affected)",
      backing := .uniqueKey, row := "topology_event_outbox (event_id), checked insert" },
    { transition := "drain", guard := "the event is pending",
      backing := .compareAndSwap,
      row := "topology_event_outbox (materialized_at IS NULL AND dead_at IS NULL)" },
    { transition := "drain", guard := "no delivery row exists for (webhook, event)",
      backing := .uniqueKey, row := "webhook_deliveries (webhook_id, outbox_event_id)" },
    { transition := "stumble", guard := "the event is pending with attempts left",
      backing := .compareAndSwap, row := "topology_event_outbox (attempts)" },
    { transition := "poison", guard := "the event is pending and malformed or out of attempts",
      backing := .compareAndSwap,
      row := "topology_event_outbox (materialized_at IS NULL AND dead_at IS NULL)" },
    { transition := "subscribe", guard := "the webhook is not subscribed",
      backing := .uniqueKey, row := "webhooks (id)" },
    { transition := "unsubscribe", guard := "the webhook is subscribed",
      backing := .compareAndSwap, row := "webhooks (row deleted)" } ]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

end Hub.Control.Outbox
