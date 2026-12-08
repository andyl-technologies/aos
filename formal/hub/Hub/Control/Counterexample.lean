import Hub.Control.Version

/-!
# Why the control plane's rules are needed

Each section is the smallest model of a weaker design, with a concrete run
that reaches the failure the specification's rule prevents. Every run is
checked by evaluation. The sections are independent.

## A version that is only a revision number (`RevisionOnly`)

The token is the row's revision. A resource is created, deleted, and created
again under the same key. A plan computed against revision one of the first
resource is accepted against revision one of its replacement
(`RevisionOnly.replacement_accepts_old_plan`). With the incarnation in the
token the same write is refused (`RevisionOnly.incarnation_refuses_old_plan`,
and in general `Hub.Control.Version.recreate_changes_token`).

## Apply split into two transactions (`SplitApply`)

The change commits in one transaction and the plan is marked applied in a
second. A crash between them leaves the plan reserved with the change
committed. The retry's change is refused as stale, so the second transaction
is never reached: the plan is reserved forever
(`SplitApply.reserved_forever_after_crash`). The specification's single
transaction has no such state
(`Hub.Control.Plan.open_plan_has_no_effect`).

## A reserve that the same key may repeat, before a change with no version (`DoubleApply`)

Reserving with an idempotency key succeeds again for the same key while the
plan is unapplied, and the change is an insert that compares no version
(issuing a token). Two requests with the same key both reserve, both insert
(`DoubleApply.same_key_applies_twice`). In the specification the insert is
in the transaction of the status compare-and-swap, so the second request's
transaction affects no plan row and inserts nothing
(`Hub.Control.Plan.applied_at_most_once`).

## A lease that is a start time (`StartTimeLease`)

An operation is `running` since a start time; it may be claimed again 120
seconds later; nothing records who holds it, and the controller's writes do
not name a claim. A controller that stalls past the 120 seconds is replaced,
and its late write lands after its replacement's
(`StartTimeLease.stale_write_lands_last`). In the specification each write
carries the claim number and the superseded controller's is refused
(`Hub.Control.Operation.reclaim_fences_children`).

## A publish whose head update is not checked (`UncheckedPublish`)

The batch marks the revision published, updates the head where its version
matches, and records a publication, without checking that the head update
affected a row. Two publishers that read the same head version both commit:
the second leaves a published revision, with a publication record, that the
head never moved to (`UncheckedPublish.published_but_not_head`). The
specification's publish is all or nothing
(`Hub.Control.Revision.published_not_beyond_head`).

## A route enabled by a batch whose pin insert is not checked (`UncheckedPin`)

The pin is inserted by `INSERT ... SELECT ... WHERE grant.state = 'active'`,
unchecked. When the grant is not active the insert affects no row and the
route is still created enabled (`UncheckedPin.enabled_without_pin`). The
specification's enable is one checked batch
(`Hub.Control.Revision.enabled_route_has_pin`).

## An outbox insert that is not checked (`UncheckedOutbox`)

The event insert selects from the owner scope and inserts nothing if the
scope was retired. The mutation commits with no event, so it is never
audited and no webhook hears of it
(`UncheckedOutbox.mutation_without_event`). In the specification the insert
is checked (`Hub.Control.Outbox.one_event_per_mutation`).

## A drainer that stops at the first bad event (`HeadOfLine`)

The drainer takes the oldest pending event; if it cannot be rendered the
drain fails and the next run takes the same event again. Every event behind
it stays pending forever (`HeadOfLine.blocked_forever`), and an audit read
that drains first fails with it (`HeadOfLine.read_fails`). The specification
settles each event on its own and dead-letters the bad one
(`Hub.Control.Outbox.pending_can_settle`), and reads do not drain.

## An audit record written after commit, best effort (`BestEffortAudit`)

The mutation commits; the audit insert is a second statement whose failure
is logged. A crash between them loses the record, and nothing ever writes
it (`BestEffortAudit.record_lost_forever`). The specification admits only
the inline and derived disciplines
(`Hub.Control.Outbox.audit_exactly_once`).

## A count cap enforced by reading the count (`CheckThenAct`)

Each creator reads the number of rows, and inserts if it is below the cap.
Two creators that read before either inserts both insert
(`CheckThenAct.cap_exceeded`). The specification's creators compare and swap
one counter row (`Hub.Control.Quota.pair_cannot_exceed`).

## Theorems

Each named above, one per section.
-/

namespace Hub.Control.Counterexample

/-! ## A version that is only a revision number -/

namespace RevisionOnly

/-- A resource row whose version is its revision alone. -/
structure Row where
  /-- The row revision: one at creation, plus one per write. -/
  revision : Nat
  /-- The value. -/
  value : Nat
  deriving DecidableEq, Repr

/-- A write against one logical key. -/
inductive Op where
  /-- Create the resource. -/
  | create (value : Nat)
  /-- Replace the value, expecting a revision. -/
  | update (expected value : Nat)
  /-- Delete the resource, expecting a revision. -/
  | delete (expected : Nat)

/-- One write: the new row state, or none if the write is refused. -/
def step : Option Row → Op → Option (Option Row)
  | none, .create value => some (some ⟨1, value⟩)
  | some row, .update expected value =>
    if row.revision = expected then some (some ⟨row.revision + 1, value⟩) else none
  | some row, .delete expected => if row.revision = expected then some none else none
  | _, _ => none

/-- Writes in order; a refused write stops the run. -/
def run : Option Row → List Op → Option (Option Row)
  | row, [] => some row
  | row, op :: rest => (step row op).bind fun next => run next rest

/-- A plan to set the value to 99 was computed against revision one of a
resource holding 10. The resource is deleted and a different one, holding
20, is created under the key. The plan is accepted and overwrites the
replacement. -/
theorem replacement_accepts_old_plan :
    run none [.create 10, .delete 1, .create 20, .update 1 99] = some (some ⟨2, 99⟩) := by
  decide

/-- The same history under the specification's token: created with identity
1, deleted, created again with identity 2. -/
def replaced : Version.State Nat Nat :=
  Version.apply
    (Version.apply (Version.apply Version.State.initial (.create 0 1 10)) (.delete 0 ⟨1, 1⟩))
    (.create 0 2 20)

/-- With the incarnation in the token, the same plan is refused against the
replacement as stale, and the replacement is untouched. -/
theorem incarnation_refuses_old_plan :
    replaced.current 0 = some ⟨2, 1⟩ ∧ ¬ Version.Allowed replaced (.update 0 ⟨1, 1⟩ 99) ∧
      Version.reason replaced (.update 0 ⟨1, 1⟩ 99) = .staleVersion := by
  decide

end RevisionOnly

/-! ## Apply split into two transactions -/

namespace SplitApply

/-- A plan's status. -/
inductive Status where
  /-- Claimed by an apply. -/
  | reserved
  /-- Marked applied. -/
  | applied
  deriving DecidableEq, Repr

/-- One plan, the resource it changes, and the applying process. -/
structure State where
  /-- The plan's status. -/
  status : Status
  /-- The resource's version. The plan expects version zero. -/
  version : Nat
  /-- Whether the applying process has committed the change and not yet
  marked the plan. Lost in a crash. -/
  inFlight : Bool
  deriving DecidableEq, Repr

/-- A step of the applying process. -/
inductive Event where
  /-- First transaction: the change, by compare-and-swap on the version. -/
  | mutate
  /-- Second transaction: mark the plan applied. Reached only by a process
  whose first transaction just committed. -/
  | finish
  /-- The process stops. -/
  | crash
  deriving DecidableEq

/-- When a step may happen. -/
def Allowed (s : State) : Event → Prop
  | .mutate => s.status = .reserved ∧ s.version = 0
  | .finish => s.status = .reserved ∧ s.inFlight = true
  | .crash => True

/-- What a step does. -/
def apply (s : State) : Event → State
  | .mutate => { s with version := s.version + 1, inFlight := true }
  | .finish => { s with status := .applied, inFlight := false }
  | .crash => { s with inFlight := false }

/-- One step. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-- The plan reserved, the change not yet made. -/
def start : State := ⟨.reserved, 0, false⟩

/-- The state after the change committed and the process crashed. -/
def crashed : State := apply (apply start .mutate) .crash

/-- The crash state is reached by allowed steps: the change is committed and
the plan still says reserved. -/
theorem crashed_reachable : Star Step start crashed ∧ crashed = ⟨.reserved, 1, false⟩ :=
  ⟨Star.head ⟨.mutate, ⟨rfl, rfl⟩, rfl⟩ (Star.single ⟨.crash, trivial, rfl⟩), rfl⟩

/-- **Reserved forever.** From the crash state no run marks the plan
applied: the retried change is refused as stale, and the second transaction
is only reached after the first. The change is committed and the plan never
says so. -/
theorem reserved_forever_after_crash {t : State} (run : Star Step crashed t) :
    t.status = .reserved ∧ t.version = 1 := by
  have stuck : t = crashed := by
    refine Star.invariant (inv := fun u => u = crashed) ?_ run rfl
    rintro u v rfl ⟨e, allowed, rfl⟩
    cases e with
    | mutate => exact absurd allowed.2 (by decide)
    | finish => exact absurd allowed.2 (by decide)
    | crash => rfl
  rw [stuck]
  exact ⟨rfl, rfl⟩

end SplitApply

/-! ## A re-entrant reserve before a change with no version -/

namespace DoubleApply

/-- One plan to issue a token, and the tokens issued. -/
structure State where
  /-- The key the plan is reserved by, if any. -/
  reservedBy : Option Nat
  /-- Whether the plan is marked applied. -/
  applied : Bool
  /-- How many token rows exist. -/
  tokens : Nat
  /-- How many requests have reserved and not yet finished. -/
  inFlight : Nat
  deriving DecidableEq, Repr

/-- A step of a request. -/
inductive Event where
  /-- Reserve with a key: succeeds if unreserved, and again for the same key
  while unapplied. -/
  | reserve (key : Nat)
  /-- Insert the token row. No version is compared. -/
  | issue
  /-- Mark the plan applied. -/
  | finish
  deriving DecidableEq

/-- One step: the new state, or none if refused. -/
def step (s : State) : Event → Option State
  | .reserve key =>
    if s.applied = false ∧ (s.reservedBy = none ∨ s.reservedBy = some key) then
      some { s with reservedBy := some key, inFlight := s.inFlight + 1 }
    else none
  | .issue => if 0 < s.inFlight then some { s with tokens := s.tokens + 1 } else none
  | .finish =>
    if 0 < s.inFlight then some { s with applied := true, inFlight := s.inFlight - 1 } else none

/-- Steps in order; a refused step stops the run. -/
def run : State → List Event → Option State
  | s, [] => some s
  | s, e :: rest => (step s e).bind fun next => run next rest

/-- Two requests with the same key both reserve and both insert: one plan,
two tokens. -/
theorem same_key_applies_twice :
    (run ⟨none, false, 0, 0⟩ [.reserve 7, .reserve 7, .issue, .issue, .finish, .finish]).map
        (·.tokens) = some 2 := by
  decide

end DoubleApply

/-! ## A lease that is a start time -/

namespace StartTimeLease

/-- An operation row with a start time for a lease, and the resource its
controller writes. -/
structure State where
  /-- When the current run started, if the operation is running. -/
  startedAt : Option Nat
  /-- The row version, incremented by each claim. -/
  version : Nat
  /-- The resource the controller writes: the value last written. -/
  resource : Nat
  deriving DecidableEq, Repr

/-- A step of a controller. -/
inductive Event where
  /-- Claim the operation, if it is not running or its start is 120 seconds
  old. -/
  | claim (now : Nat)
  /-- Write the resource. The write names no claim. -/
  | write (value : Nat)
  deriving DecidableEq

/-- One step: the new state, or none if refused. -/
def step (s : State) : Event → Option State
  | .claim now =>
    match s.startedAt with
    | none => some { s with startedAt := some now, version := s.version + 1 }
    | some started =>
      if started + 120 ≤ now then some { s with startedAt := some now, version := s.version + 1 }
      else none
  | .write value => some { s with resource := value }

/-- Steps in order; a refused step stops the run. -/
def run : State → List Event → Option State
  | s, [] => some s
  | s, e :: rest => (step s e).bind fun next => run next rest

/-- A controller claims at time 0 and stalls. A second claims at 120 and
writes the current desired value, 2. The first wakes and writes the value it
computed earlier, 1. The stale write lands last and is accepted. -/
theorem stale_write_lands_last :
    run ⟨none, 0, 0⟩ [.claim 0, .claim 120, .write 2, .write 1] = some ⟨some 120, 2, 1⟩ := by
  decide

end StartTimeLease

/-! ## A publish whose head update is not checked -/

namespace UncheckedPublish

/-- A policy head and its revisions. -/
structure State where
  /-- The revision the head names. -/
  head : Nat
  /-- The head's version. -/
  headVersion : Nat
  /-- The revisions marked published, newest first. -/
  published : List Nat
  /-- The publication records: (revision, head version claimed). -/
  publications : List (Nat × Nat)
  deriving DecidableEq, Repr

/-- The unchecked batch: mark the revision published, move the head if its
version matches, and record the publication at the next version, whether or
not the head moved. -/
def publish (s : State) (revision expected : Nat) : State :=
  { head := if s.headVersion = expected then revision else s.head
    headVersion := if s.headVersion = expected then s.headVersion + 1 else s.headVersion
    published := revision :: s.published
    publications := (revision, expected + 1) :: s.publications }

/-- Two publishers read head version 0. The first publishes revision 1. The
second publishes revision 2 with the stale version: revision 2 is marked
published and has a publication record, and the head is still revision 1. -/
theorem published_but_not_head :
    let s := publish (publish ⟨0, 0, [], []⟩ 1 0) 2 0
    s.head = 1 ∧ 2 ∈ s.published ∧ (2, 1) ∈ s.publications := by
  decide

end UncheckedPublish

/-! ## A route enabled by a batch whose pin insert is not checked -/

namespace UncheckedPin

/-- A route, its grant, and its pin rows. -/
structure State where
  /-- Whether the grant the route reaches through is active. -/
  grantActive : Bool
  /-- Whether the route exists and is enabled. -/
  routeEnabled : Bool
  /-- How many pin rows the route holds. -/
  pins : Nat
  deriving DecidableEq, Repr

/-- The unchecked batch: insert the route enabled, and insert the pin only
where the grant is active, without checking that a pin row was inserted. -/
def createEnabled (s : State) : State :=
  { s with routeEnabled := true, pins := s.pins + if s.grantActive then 1 else 0 }

/-- With the grant revoked, the route is created enabled and holds no
pin. -/
theorem enabled_without_pin :
    createEnabled ⟨false, false, 0⟩ = ⟨false, true, 0⟩ := by
  decide

end UncheckedPin

/-! ## An outbox insert that is not checked -/

namespace UncheckedOutbox

/-- Committed mutations and their outbox events. -/
structure State where
  /-- How many mutations have committed. -/
  mutations : Nat
  /-- How many outbox events exist. -/
  events : Nat
  deriving DecidableEq, Repr

/-- The unchecked batch: commit the mutation, and insert the event by
selecting from the owner scope, which yields no row if the scope was
retired. -/
def commit (s : State) (scopeRetired : Bool) : State :=
  { mutations := s.mutations + 1, events := s.events + if scopeRetired then 0 else 1 }

/-- A mutation under a retired scope commits with no event. -/
theorem mutation_without_event : commit ⟨0, 0⟩ true = ⟨1, 0⟩ := by
  decide

end UncheckedOutbox

/-! ## A drainer that stops at the first bad event -/

namespace HeadOfLine

/-- An outbox event: whether it can be rendered, and whether it is
settled. -/
structure Entry where
  /-- Whether the event's payload can be rendered. -/
  wellFormed : Bool
  /-- Whether the event has been materialized. -/
  settled : Bool
  deriving DecidableEq, Repr

/-- One drain run: settle the oldest pending event if it can be rendered;
otherwise fail and change nothing. -/
def drain : List Entry → List Entry
  | [] => []
  | e :: rest =>
    if e.settled then e :: drain rest
    else if e.wellFormed then { e with settled := true } :: rest
    else e :: rest

/-- Whether a drain run fails: the oldest pending event cannot be
rendered. -/
def drainFails : List Entry → Bool
  | [] => false
  | e :: rest => if e.settled then drainFails rest else !e.wellFormed

/-- An audit read that drains first: it fails when the drain fails. -/
def read (outbox : List Entry) : Option (List Entry) :=
  if drainFails outbox then none else some (drain outbox)

/-- One step: a drain run. -/
def Step (s t : List Entry) : Prop :=
  t = drain s

/-- A malformed event followed by a good one, both pending. -/
def blocked : List Entry := [⟨false, false⟩, ⟨true, false⟩]

/-- **Blocked forever.** However many times the drainer runs, the good event
behind the malformed one is never settled. -/
theorem blocked_forever {t : List Entry} (run : Star Step blocked t) : t = blocked := by
  refine Star.invariant (inv := fun u => u = blocked) ?_ run rfl
  rintro u v rfl rfl
  decide

/-- The audit read that drains first fails for as long as the malformed
event is there. -/
theorem read_fails : read blocked = none := by
  decide

end HeadOfLine

/-! ## An audit record written after commit, best effort -/

namespace BestEffortAudit

/-- Mutations, their audit records, and the process's pending inserts. -/
structure State where
  /-- How many mutations have committed. -/
  mutations : Nat
  /-- How many audit records exist. -/
  audits : Nat
  /-- How many audit inserts the process still intends to make. Lost in a
  crash. -/
  pending : Nat
  deriving DecidableEq, Repr

/-- A step of the process. -/
inductive Event where
  /-- A mutation commits; its audit insert is still to come. -/
  | mutate
  /-- The audit insert of a committed mutation. -/
  | audit
  /-- The process stops, or the insert fails and the error is logged. -/
  | crash
  deriving DecidableEq

/-- When a step may happen. -/
def Allowed (s : State) : Event → Prop
  | .mutate => True
  | .audit => 0 < s.pending
  | .crash => True

/-- What a step does. -/
def apply (s : State) : Event → State
  | .mutate => { s with mutations := s.mutations + 1, pending := s.pending + 1 }
  | .audit => { s with audits := s.audits + 1, pending := s.pending - 1 }
  | .crash => { s with pending := 0 }

/-- One step. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-- The state after one mutation committed and the process crashed before
its audit insert. -/
def lost : State := apply (apply ⟨0, 0, 0⟩ .mutate) .crash

/-- **Lost forever.** From that state, in every later state there are fewer
audit records than mutations: nothing ever writes the missing record. -/
theorem record_lost_forever {t : State} (run : Star Step lost t) : t.audits < t.mutations := by
  have short : t.audits + t.pending < t.mutations := by
    refine Star.invariant (inv := fun u => u.audits + u.pending < u.mutations) ?_ run (by decide)
    rintro u v inv ⟨e, allowed, rfl⟩
    cases e with
    | mutate => simp only [apply]; omega
    | audit =>
      have : 0 < u.pending := allowed
      simp only [apply]
      omega
    | crash => simp only [apply]; omega
  omega

end BestEffortAudit

/-! ## A count cap enforced by reading the count -/

namespace CheckThenAct

/-- The rows of a capped table and what each of two creators last read. -/
structure State where
  /-- How many rows exist. -/
  rows : Nat
  /-- The count each creator read, if it has read. -/
  seen : Bool → Option Nat

/-- A step of one of two creators. -/
inductive Event where
  /-- Read the number of rows. -/
  | read (creator : Bool)
  /-- Insert a row, if the count read was below the cap. -/
  | insert (creator : Bool)

/-- One step with a cap: the new state, or none if refused. -/
def step (cap : Nat) (s : State) : Event → Option State
  | .read creator => some { s with seen := fun c => if c = creator then some s.rows else s.seen c }
  | .insert creator =>
    match s.seen creator with
    | some count => if count < cap then some { s with rows := s.rows + 1 } else none
    | none => none

/-- Steps in order; a refused step stops the run. -/
def run (cap : Nat) : State → List Event → Option State
  | s, [] => some s
  | s, e :: rest => (step cap s e).bind fun next => run cap next rest

/-- With a cap of one, two creators that both read before either inserts
both insert: two rows. -/
theorem cap_exceeded :
    (run 1 ⟨0, fun _ => none⟩ [.read true, .read false, .insert true, .insert false]).map
        (·.rows) = some 2 := by
  decide

end CheckThenAct

end Hub.Control.Counterexample
