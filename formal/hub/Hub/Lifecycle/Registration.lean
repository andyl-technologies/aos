import Hub.Clock
import Hub.Lifecycle.Trace

/-!
# Registration expiry and the transaction deadline

`Hub.Lifecycle.Schema` lets a contracting migration raise the oldest binary
generation that may serve (`requires`, here the **floor**) only when no
registered replica is below it, and makes every commit compare the schema
row. It leaves two things open: how a registration ends, and how long a
transaction that began before the floor moved may still run. This module
specifies both with their clocks, and
`Hub.Lifecycle.RegistrationInvariant` proves that a replica whose
registration has ended has stopped before the floor can pass it.

## Clocks

There are two kinds of clock and no shared one. The **registry's clock** is
the database server's: every registration row's expiry is written and
compared on it. Each **replica's clock** is its own. The one assumption is
the skew bound of `Hub.Clock`: a replica's reading and the registry's
reading, taken at the same moment, differ by at most `skew`. Every step that
uses a replica's clock carries the reading as an input, and the model admits
any reading within the bound.

## How a registration ends

A registration row names a replica, its binary generation, and an expiry on
the registry's clock. A replica renews it with a **heartbeat** every
`interval`; a heartbeat sets the expiry to the registry's time plus `ttl`,
and is refused when the replica's generation is below the floor. Before it
sends a heartbeat the replica notes its own clock; if the heartbeat is
acknowledged, that reading is its `granted` time.

* **Lapse.** A row whose expiry has passed on the registry's clock may be
  removed by anyone. This is the only step that removes a row. It happens to
  a replica that stopped heartbeating: one that died, or one cut off from the
  database.
* **Eviction.** An operator marks a row `evicted`. An evicted row is not
  renewed: the replica's next heartbeat is refused. The row stays, and keeps
  counting against the floor, until it lapses. Eviction therefore unblocks a
  contracting migration within `ttl`, and never sooner, because the evicted
  replica may be alive and serving on the strength of its last heartbeat.

A replica **begins work only while its own clock reads earlier than
`granted + ttl - margin`**, with `margin` at least twice the skew bound. That
is the whole of its obligation; it never needs to learn that it was evicted
or that its row lapsed.

## How long a transaction runs

A replica aborts a transaction once its own clock reads `deadline` past the
reading at which the transaction began. The **commit guard** of
`Hub.Lifecycle.Schema` remains: a commit compares the floor with the
binary's generation in the transaction itself. The guard is what makes
safety exact; the deadline is what makes the guard never fire in a rollout
that follows the rule below.

## When the floor may move

A contracting step raises the floor only when

1. every registration row, evicted or not, names a generation at or above
   the new floor, and
2. the registry's clock reads at least `wait` past the most recent lapse,
   with `wait` at least the deadline plus twice the skew bound.

The first condition means every replica below the new floor has lapsed, and
so has stopped beginning work. The second gives each of them time to pass
the deadline of whatever it had already begun.

## What backs each guard

A heartbeat is an upsert of the replica's own row that compares the floor on
the schema row, which it locks, and the row's `evicted` flag. A lapse is a
delete with `expires <= now()` on the database's clock. Raising the floor
reads the registration rows and the last-lapse time while holding the schema
row's lock, and heartbeats and lapses take the same lock. A commit compares
the schema row, which the transaction locks. Beginning work and the deadline
are local decisions of a replica on its own clock.

## Continued elsewhere

This machine holds only the registrations, the floor, and the replicas'
transactions. `Hub.Lifecycle.Fleet` runs it together with the schema machine
of `Hub.Lifecycle.Schema`, where the floor is raised by the `start` of a
contracting script.

## Theorems

* `Timing.standard_valid`: the deployed constants satisfy the inequalities.
* `near_iff_agree`: the bound used here is the skew bound of `Hub.Clock`.
* `State.put_same`, `State.put_other`: lookups after one replica is replaced.
* `eligible_iff`, `timely_iff`: what the two local decisions mean.
* `renewed_in_time`: a replica that renews on schedule, even missing one
  heartbeat, may always begin work.
* `check_sound`, `check_complete`: `check` accepts exactly the allowed steps.
-/

namespace Hub.Lifecycle.Registration

open Hub.Clock

/-! ## Timing -/

/-- The constants, in seconds. -/
structure Timing where
  /-- How long a heartbeat keeps a registration, on the registry's clock. -/
  ttl : Nat
  /-- How often a replica heartbeats and re-checks. -/
  interval : Nat
  /-- How long before `granted + ttl`, on its own clock, a replica stops
  beginning work. -/
  margin : Nat
  /-- How old a transaction may be, on its replica's clock, before the
  replica aborts it. -/
  deadline : Nat
  /-- How long after the most recent lapse, on the registry's clock, the
  floor may be raised. -/
  wait : Nat
  /-- The assumed bound on disagreement between a replica's clock and the
  registry's. -/
  skew : Nat
  deriving DecidableEq, Repr

/-- The inequalities the protocol rests on. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- A replica heartbeats at some positive interval. -/
  interval_pos : 0 < tm.interval
  /-- A transaction may run for some positive time. -/
  deadline_pos : 0 < tm.deadline
  /-- Stopping `margin` early covers the skew in both directions. -/
  skew_covered : 2 * tm.skew ≤ tm.margin
  /-- A replica that misses one heartbeat still renews before it stops. -/
  renew_in_time : 2 * tm.interval + tm.margin < tm.ttl
  /-- The wait covers the deadline and the skew in both directions. -/
  wait_covers : tm.deadline + 2 * tm.skew ≤ tm.wait

/-- The deployed constants: a 120 second registration renewed every 30
seconds, work stops 15 seconds early, a 30 second transaction deadline, a 40
second wait before a contracting step, 5 seconds of skew. -/
def Timing.standard : Timing :=
  { ttl := 120, interval := 30, margin := 15, deadline := 30, wait := 40, skew := 5 }

/-- The deployed constants satisfy the inequalities. -/
theorem Timing.standard_valid : Timing.standard.Valid :=
  ⟨by decide, by decide, by decide, by decide, by decide⟩

/-- A replica's reading and the registry's, taken at the same moment, differ
by at most the skew bound. -/
abbrev near (tm : Timing) (reading registry : Nat) : Prop :=
  reading ≤ registry + tm.skew ∧ registry ≤ reading + tm.skew

/-- The bound used here is the skew bound of `Hub.Clock`. -/
theorem near_iff_agree (tm : Timing) (reading registry : Nat) :
    near tm reading registry ↔ Agree ⟨tm.skew⟩ reading registry :=
  Iff.rfl

/-! ## State -/

/-- A registration row. -/
structure Row where
  /-- The replica the row belongs to. -/
  replica : Nat
  /-- The newest schema generation of the replica's binary. -/
  generation : Nat
  /-- When the row lapses, on the registry's clock. -/
  expires : Nat
  /-- An operator has evicted the replica: the row is not renewed. -/
  evicted : Bool
  deriving DecidableEq, Repr

/-- One replica process. All of it is volatile except `lapsedAt`, which is
bookkeeping. -/
structure Replica where
  /-- Whether the process exists. -/
  up : Bool
  /-- The newest schema generation of its binary. -/
  generation : Nat
  /-- Its own clock when it sent its last acknowledged heartbeat. -/
  granted : Option Nat
  /-- Its own clock when its open transaction began, if one is open. -/
  work : Option Nat
  /-- The registry's clock when a row of this replica last lapsed. Kept to
  state the invariant. -/
  lapsedAt : Nat
  deriving DecidableEq, Repr

/-- The registry and every replica. -/
structure State where
  /-- The registry's clock. -/
  registry : Nat
  /-- The registration rows. -/
  rows : List Row
  /-- The oldest binary generation that may serve. -/
  floor : Nat
  /-- The registry's clock at the most recent lapse. -/
  quiet : Nat
  /-- Each replica's state. -/
  replicas : Nat → Replica
  /-- Every commit: the committing binary's generation and the floor it
  compared, newest first. Kept to state the theorems. -/
  commits : List (Nat × Nat)

/-- A replica with no process. -/
def Replica.absent : Replica :=
  { up := false, generation := 0, granted := none, work := none, lapsedAt := 0 }

/-- No registration, floor zero, no process. -/
def State.initial : State :=
  { registry := 0, rows := [], floor := 0, quiet := 0, replicas := fun _ => .absent, commits := [] }

/-- The state with replica `r` replaced. -/
def State.put (s : State) (r : Nat) (x : Replica) : State :=
  { s with replicas := fun j => if j = r then x else s.replicas j }

/-- The replica just written is the one read back. -/
@[simp] theorem State.put_same (s : State) (r : Nat) (x : Replica) :
    (s.put r x).replicas r = x := by
  simp [State.put]

/-- Writing one replica leaves the others alone. -/
@[simp] theorem State.put_other (s : State) {j r : Nat} (x : Replica) (h : j ≠ r) :
    (s.put r x).replicas j = s.replicas j := by
  simp [State.put, h]

/-! ## The two local decisions -/

/-- Whether a replica may begin work at a reading of its own clock: it has an
acknowledged heartbeat, and the reading is more than `margin` before
`granted + ttl`. -/
def eligible (tm : Timing) (x : Replica) (now : Nat) : Bool :=
  match x.granted with
  | some sent => decide (now + tm.margin < sent + tm.ttl)
  | none => false

/-- Whether a replica's open transaction is within its deadline at a reading
of its own clock. -/
def timely (tm : Timing) (x : Replica) (now : Nat) : Bool :=
  match x.work with
  | some began => decide (now < began + tm.deadline)
  | none => false

/-- A replica may begin work when it has a granted time and the reading is
more than `margin` before its end. -/
theorem eligible_iff {tm : Timing} {x : Replica} {now : Nat} :
    eligible tm x now = true ↔ ∃ sent, x.granted = some sent ∧ now + tm.margin < sent + tm.ttl := by
  cases h : x.granted <;> simp [eligible, h]

/-- A transaction is within its deadline when one is open and began less than
`deadline` before the reading. -/
theorem timely_iff {tm : Timing} {x : Replica} {now : Nat} :
    timely tm x now = true ↔ ∃ began, x.work = some began ∧ now < began + tm.deadline := by
  cases h : x.work <;> simp [timely, h]

/-- A replica that heartbeats every `interval` may begin work at any reading
up to two intervals after its last acknowledged heartbeat: one missed
heartbeat does not stop it. -/
theorem renewed_in_time {tm : Timing} (valid : tm.Valid) {x : Replica} {sent now : Nat}
    (granted : x.granted = some sent) (onSchedule : now ≤ sent + 2 * tm.interval) :
    eligible tm x now = true := by
  have := valid.renew_in_time
  exact eligible_iff.mpr ⟨sent, granted, by omega⟩

/-! ## Steps -/

/-- One step of a replica, the operator, the registry, or the passage of
time. Readings named `now` and `sent` are the replica's own. -/
inductive Event where
  /-- A process starts with a binary of this generation. -/
  | boot (replica : Nat) (generation : Nat)
  /-- A heartbeat the replica sent at its reading `sent` reaches the
  registry when the replica's clock reads `now`. `ack` says whether the
  replica learns that it succeeded. -/
  | heartbeat (replica : Nat) (sent now : Nat) (ack : Bool)
  /-- An operator evicts a replica: its row is no longer renewed. -/
  | evict (replica : Nat)
  /-- A row of this replica whose expiry has passed is removed. -/
  | lapse (replica : Nat)
  /-- A contracting step raises the floor. -/
  | raise (floor : Nat)
  /-- A replica begins a transaction at its reading `now`. -/
  | begin (replica : Nat) (now : Nat)
  /-- A replica commits its transaction at its reading `now`. -/
  | commit (replica : Nat) (now : Nat)
  /-- A replica abandons its transaction. -/
  | abort (replica : Nat)
  /-- A process dies. A graceful stop is the same step. -/
  | crash (replica : Nat)
  /-- Time passes: the registry's clock advances. -/
  | elapse (seconds : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. -/
def Allowed (tm : Timing) (s : State) : Event → Prop
  | .boot r _ => (s.replicas r).up = false
  | .heartbeat r sent now _ =>
    (s.replicas r).up = true ∧ sent ≤ now ∧ near tm now s.registry ∧
      s.floor ≤ (s.replicas r).generation ∧ ∀ row ∈ s.rows, row.replica = r → row.evicted = false
  | .evict r => ∃ row ∈ s.rows, row.replica = r
  | .lapse r => ∃ row ∈ s.rows, row.replica = r ∧ row.expires ≤ s.registry
  | .raise f =>
    s.floor < f ∧ (∀ row ∈ s.rows, f ≤ row.generation) ∧ s.quiet + tm.wait ≤ s.registry
  | .begin r now =>
    (s.replicas r).up = true ∧ (s.replicas r).work = none ∧ near tm now s.registry ∧
      eligible tm (s.replicas r) now = true
  | .commit r now =>
    near tm now s.registry ∧ timely tm (s.replicas r) now = true ∧
      s.floor ≤ (s.replicas r).generation
  | .abort r => (s.replicas r).work.isSome = true
  | .crash r => (s.replicas r).up = true
  | .elapse _ => True

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (tm : Timing) (s : State) (e : Event) : Decidable (Allowed tm s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- Whether a row is one a lapse of replica `r` removes. -/
def lapsing (registry r : Nat) (row : Row) : Bool :=
  decide (row.replica = r) && decide (row.expires ≤ registry)

/-- A row after replica `r` is evicted: its own row is marked, others are
left alone. -/
def mark (r : Nat) (row : Row) : Row :=
  if row.replica = r then { row with evicted := true } else row

/-- What a step does. -/
def apply (tm : Timing) (s : State) : Event → State
  | .boot r g =>
    s.put r { up := true, generation := g, granted := none, work := none,
              lapsedAt := (s.replicas r).lapsedAt }
  | .heartbeat r sent _ ack =>
    { s.put r
        { s.replicas r with granted := if ack then some sent else (s.replicas r).granted } with
      rows :=
        ⟨r, (s.replicas r).generation, s.registry + tm.ttl, false⟩ ::
          s.rows.filter (·.replica ≠ r) }
  | .evict r =>
    { s with rows := s.rows.map (mark r) }
  | .lapse r =>
    { s.put r { s.replicas r with lapsedAt := s.registry } with
      rows := s.rows.filter fun row => !lapsing s.registry r row
      quiet := s.registry }
  | .raise f => { s with floor := f }
  | .begin r now => s.put r { s.replicas r with work := some now }
  | .commit r _ =>
    { s.put r { s.replicas r with work := none } with
      commits := ((s.replicas r).generation, s.floor) :: s.commits }
  | .abort r => s.put r { s.replicas r with work := none }
  | .crash r => s.put r { s.replicas r with up := false, granted := none, work := none }
  | .elapse n => { s with registry := s.registry + n }

/-- Any allowed step. -/
abbrev Step (tm : Timing) : State → State → Prop := StepOf (Allowed tm) (apply tm)

/-! ## Deciding a step -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- Boot: the replica already has a process. -/
  | alreadyUp
  /-- The replica has no process. -/
  | down
  /-- Heartbeat: the send reading is after the arrival reading. -/
  | sentAfterArrival
  /-- The replica's reading is outside the skew bound of the registry's. -/
  | clockOutOfBound
  /-- Heartbeat: the binary's generation is below the floor. -/
  | belowFloor
  /-- Heartbeat: the replica was evicted and its row has not lapsed. -/
  | evicted
  /-- Evict: the replica has no row. -/
  | notRegistered
  /-- Lapse: the replica has no row whose expiry has passed. -/
  | notExpired
  /-- Raise: the new floor is not above the current one. -/
  | floorNotHigher
  /-- Raise: a registration row names a generation below the new floor. -/
  | rowBelowFloor
  /-- Raise: the wait after the most recent lapse has not passed. -/
  | mustWait
  /-- Begin: a transaction is already open. -/
  | workOpen
  /-- Begin: no acknowledged heartbeat, or too close to its end. -/
  | registrationSpent
  /-- Commit: no transaction is open, or it is past its deadline. -/
  | pastDeadline
  /-- Commit: the schema guard refuses; the binary is below the floor. -/
  | schemaGuard
  /-- Abort: no transaction is open. -/
  | noWork
  deriving DecidableEq, Repr

/-- Decides whether a step is allowed and says why not. -/
def check (tm : Timing) (s : State) : Event → Option Refusal
  | .boot r _ => firstFailure [(decide ((s.replicas r).up = false), .alreadyUp)]
  | .heartbeat r sent now _ =>
    firstFailure
      [((s.replicas r).up, .down), (decide (sent ≤ now), .sentAfterArrival),
       (decide (near tm now s.registry), .clockOutOfBound),
       (decide (s.floor ≤ (s.replicas r).generation), .belowFloor),
       (decide (∀ row ∈ s.rows, row.replica = r → row.evicted = false), .evicted)]
  | .evict r => firstFailure [(decide (∃ row ∈ s.rows, row.replica = r), .notRegistered)]
  | .lapse r =>
    firstFailure
      [(decide (∃ row ∈ s.rows, row.replica = r ∧ row.expires ≤ s.registry), .notExpired)]
  | .raise f =>
    firstFailure
      [(decide (s.floor < f), .floorNotHigher),
       (decide (∀ row ∈ s.rows, f ≤ row.generation), .rowBelowFloor),
       (decide (s.quiet + tm.wait ≤ s.registry), .mustWait)]
  | .begin r now =>
    firstFailure
      [((s.replicas r).up, .down), (decide ((s.replicas r).work = none), .workOpen),
       (decide (near tm now s.registry), .clockOutOfBound),
       (eligible tm (s.replicas r) now, .registrationSpent)]
  | .commit r now =>
    firstFailure
      [(decide (near tm now s.registry), .clockOutOfBound),
       (timely tm (s.replicas r) now, .pastDeadline),
       (decide (s.floor ≤ (s.replicas r).generation), .schemaGuard)]
  | .abort r => firstFailure [((s.replicas r).work.isSome, .noWork)]
  | .crash r => firstFailure [((s.replicas r).up, .down)]
  | .elapse _ => none

/-- A step the check accepts is allowed. -/
theorem check_sound {tm : Timing} {s : State} {e : Event} (accepted : check tm s e = none) :
    Allowed tm s e := by
  cases e <;>
    first
    | trivial
    | (simp only [check, firstFailure_cons, firstFailure_nil, decide_eq_true_eq, and_true]
         at accepted
       exact accepted)

/-- An allowed step is accepted. -/
theorem check_complete {tm : Timing} {s : State} {e : Event} (allowed : Allowed tm s e) :
    check tm s e = none := by
  cases e <;>
    first
    | rfl
    | (simp only [check, firstFailure_cons, firstFailure_nil, decide_eq_true_eq, and_true]
       exact allowed)

end Hub.Lifecycle.Registration
