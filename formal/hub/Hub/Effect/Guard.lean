import Hub.Store

/-!
# The per-key mutation guard

Every physical object key has one durable guard: a Durable Object for the
deployment bucket, a journal row for a native store. Every request that can
change what the key holds is sent by its guard, and the guard sends one at a
time. This module is the guard's protocol for one key: the state it keeps,
the steps it takes, and the steps the rest of the world takes around it.

**Why a guard.** A provider request has three possible ends. The reply
arrives. The request fails before it reaches the provider. Or the reply is
lost, or the process dies waiting for it, and then nobody knows: the request
may have taken effect, may take effect later, or never will. A second request
sent in that state can be overtaken by the first. The guard exists so that
this cannot happen, and so that the unknown state always ends.

**The protocol.**

1. *Begin.* Persist the exact intent (`Intent`: the caller's operation
   identifier, what the request does, and a fresh attempt number) before any
   provider I/O. Only one intent may be pending. While one is, every other
   operation on the key is refused.
2. *Dispatch.* In one turn, with no await in between, persist the dispatch
   time on the guard's own clock and call the provider. A PUT carries the
   attempt number as object metadata (`Hub.Store.Object.stamp`). An intent
   without a dispatch time has provably sent nothing.
3. *Acknowledge.* When the provider's terminal reply arrives at the live
   continuation, write the receipt, advance the incarnation, and clear the
   intent, in one atomic write to the guard's storage.
4. *Replay.* A request that names an operation with a receipt gets the
   receipt back. No provider I/O happens.
5. *Settle.* An intent whose continuation is gone has an unknown outcome.
   Once the dispatch time plus `Timing.dispatchLag` has passed on the guard's
   clock, the guard reads the object under its own serialization and records
   what it finds as the outcome: a PUT took effect exactly if the object
   carries this attempt's number; a DELETE took effect exactly if the object
   is absent. An intent with no dispatch time settles at once as not
   performed. Settlement writes the receipt and clears the intent like an
   acknowledgement.

**The incarnation.** The guard counts the visible changes of its key. Each
acknowledged or settled PUT or DELETE that took effect advances `incarnation`
by one, and a byte-identical replacement counts. A deletion names the
incarnation that was reviewed and is refused unless that is still the current
one (`Kind.Current`), so it can only ever remove the object it was issued
for. The counter, the attempt counter, and a pending intent are never pruned
and are not derived from the SQL database: restoring the database, rotating a
credential, or changing a binding leaves them as they are (`Event.restoreSql`
changes nothing the guard owns).

**What backs each step.** A guard's storage is written by one actor at a
time, so each step below is one atomic write. Nothing compares a clock of one
actor with a clock of another: every time in a guard's state was read from
that guard's clock.

**The platform assumption.** There is exactly one: a request dispatched at
guard time `t` takes effect by `Timing.landBy t` or never. The bound is the
provider's request timeout plus the longest the executor can be paused
between reading its clock and the request leaving. `Timing.Valid` requires
the settlement wait to cover it. It appears in the model as the guard of
`Event.land`. `Hub.Effect.Counterexample` shows what goes wrong without it.

**Receipts and their retirement.** A receipt is what makes a retry harmless,
so it may be removed only when no retry can come. The caller's own record of
the operation must be terminal (`Event.finish`), the caller must have told
the guard so (`Event.release`, which stamps the receipt with the guard's
clock), and `Timing.callLag` must have passed since, to outlast a retry that
was already in transit. Retirement removes the receipt and nothing else.

**Scope.** One key, with PUT and DELETE; a server-side copy into the key is a
PUT whose body is the source's. Multipart sessions are not here. The model
sends an unconditional DELETE: under the guard nothing else can change the
key before it lands, which `Hub.Effect.Invariant` proves, and a provider
condition can only refuse more.

## Theorems

* `Timing.standard_valid`: the proposed constants satisfy the timing requirement.
* `check_iff`: the executable check accepts exactly the allowed events.
* `replay_star`: a list of events the check accepts is a run of the protocol.
* `replay_changes_nothing`: answering a retry from its receipt changes no state at all.
* `restoreSql_keeps_guard`: a database restore changes nothing but the callers' own records.
-/

namespace Hub.Effect

open Hub.Store (Body Object)

/-! ## Timing -/

/-- The durations the guard depends on, in seconds. -/
structure Timing where
  /-- The longest a provider keeps working on a request before it gives up. -/
  providerTimeout : Nat
  /-- The longest the executor can be paused between reading its clock for
  the dispatch mark and the request leaving the process. -/
  continuation : Nat
  /-- How long after the dispatch mark the guard waits before it settles an
  unknown outcome by observation. -/
  dispatchLag : Nat
  /-- How long after a caller releases a receipt the guard keeps it, to
  outlast a retry of the operation that was already on its way. -/
  callLag : Nat
  deriving Repr

/-- The latest guard time at which a request dispatched at `sent` can take
effect. This is the platform assumption. -/
def Timing.landBy (cfg : Timing) (sent : Time) : Time :=
  sent + cfg.providerTimeout + cfg.continuation

/-- What the durations must satisfy for settlement to be sound. -/
structure Timing.Valid (cfg : Timing) : Prop where
  /-- The settlement wait covers the provider timeout and the continuation
  pause. -/
  covers : cfg.providerTimeout + cfg.continuation ≤ cfg.dispatchLag

/-- The proposed constants: a five minute provider timeout, a five minute
continuation bound, and fifteen minute waits. -/
def Timing.standard : Timing :=
  { providerTimeout := 300, continuation := 300, dispatchLag := 900, callLag := 900 }

/-- The proposed constants are valid. -/
theorem Timing.standard_valid : Timing.standard.Valid :=
  ⟨by decide⟩

/-! ## Records -/

/-- A caller's operation identifier. A retry of an operation reuses it. -/
abbrev OpId := Nat

/-- What an operation does to the key. -/
inductive Kind where
  /-- Write these bytes. -/
  | put (body : Body)
  /-- Remove the object, which was reviewed as this incarnation. -/
  | delete (reviewed : Nat)
  deriving DecidableEq, Repr

/-- A pending intent: the operation the guard has committed to and not yet
recorded an outcome for. -/
structure Intent where
  /-- The caller's operation identifier. -/
  id : OpId
  /-- What the operation does. -/
  kind : Kind
  /-- The guard's attempt number, unique among all attempts at this key. A
  PUT carries it as object metadata. -/
  attempt : Nat
  /-- The guard's clock when it called the provider, persisted in the same
  turn immediately before the call. `none` means no request was ever sent. -/
  dispatched : Option Time
  deriving DecidableEq, Repr

/-- The provider's terminal reply to a request that took effect. -/
inductive Outcome where
  /-- The PUT was stored as this upload version. -/
  | stored (upload : Nat)
  /-- The DELETE removed the object. -/
  | deleted
  deriving DecidableEq, Repr

/-- The recorded end of an operation. -/
inductive Result where
  /-- The PUT took effect and created this incarnation, as this upload. -/
  | stored (incarnation upload : Nat)
  /-- The DELETE took effect; the key's absence is this incarnation. -/
  | deleted (incarnation : Nat)
  /-- The request did not take effect and never will. The caller may submit
  the work again under a new operation identifier. -/
  | notPerformed
  deriving DecidableEq, Repr

/-- The result that records a reply as the given incarnation. -/
def Outcome.result (incarnation : Nat) : Outcome → Result
  | .stored upload => .stored incarnation upload
  | .deleted => .deleted incarnation

/-- Whether the key holds an object after the reply. -/
def Outcome.leavesObject : Outcome → Bool
  | .stored _ => true
  | .deleted => false

/-- A terminal receipt. -/
structure Receipt where
  /-- What the operation was. A replay must name the same. -/
  kind : Kind
  /-- How it ended. -/
  result : Result
  /-- The guard's clock when the caller released the receipt, if it has. -/
  released : Option Time
  deriving DecidableEq, Repr

/-- A provider request that has been sent and has neither taken effect nor
been lost. -/
structure Flight where
  /-- The guard's clock when it was dispatched. -/
  sent : Time
  /-- What it does when it lands. -/
  kind : Kind
  deriving DecidableEq, Repr

/-! ## State -/

/-- One key: the provider's side, the requests in flight, the guard, and the
callers' records. -/
structure State where
  /-- Provider: the object under the key. -/
  object : Option Object
  /-- Provider: the upload version the next PUT receives. -/
  nextUpload : Nat
  /-- Network: the requests in flight, by attempt number. -/
  flights : Map Nat Flight
  /-- Guard: its own clock. -/
  now : Time
  /-- Guard, durable, never pruned: the number of visible changes recorded. -/
  incarnation : Nat
  /-- Guard, durable: whether the last recorded visible change left an
  object. -/
  live : Bool
  /-- Guard, durable, never pruned: the next attempt number. -/
  attempts : Nat
  /-- Guard, durable: the pending intent. -/
  pending : Option Intent
  /-- Guard, durable until retired: terminal receipts by operation. -/
  receipts : Map OpId Receipt
  /-- Guard, volatile: whether the continuation that began the pending
  intent is still alive to receive the provider's reply. -/
  running : Bool
  /-- Environment: the provider's reply to the pending intent's request, once
  it has taken effect. Only a live continuation ever reads it. -/
  landed : Option Outcome
  /-- Callers, in the SQL database: whether the operation's own record is
  terminal. A caller with a terminal record does not submit the operation. -/
  done : OpId → Bool
  /-- Bookkeeping for the theorems: the number of visible changes the
  provider has made. No step reads it. -/
  landings : Nat
  /-- Bookkeeping for the theorems: how many times each operation has been
  dispatched. No step reads it. -/
  runs : OpId → Nat

/-- A key nobody has written. -/
def State.init : State :=
  { object := none, nextUpload := 0, flights := Map.empty, now := 0, incarnation := 0,
    live := false, attempts := 0, pending := none, receipts := Map.empty, running := false,
    landed := none, done := fun _ => false, landings := 0, runs := fun _ => 0 }

/-- Whether an operation may begin now. A PUT always may. A DELETE may only
while the incarnation it reviewed is the current one and holds an object. -/
def Kind.Current (s : State) : Kind → Prop
  | .put _ => True
  | .delete reviewed => s.live = true ∧ reviewed = s.incarnation

/-- Whether an unknown intent may be settled at guard time `now`: nothing was
dispatched, or the settlement wait since the dispatch has passed. -/
def Intent.Settleable (cfg : Timing) (now : Time) (i : Intent) : Prop :=
  match i.dispatched with
  | none => True
  | some sent => sent + cfg.dispatchLag < now

/-! ## Events -/

/-- One step of one actor. -/
inductive Event where
  /-- Guard: persist the intent for a new operation. -/
  | begin (id : OpId) (kind : Kind)
  /-- Guard: persist the dispatch time and call the provider. -/
  | dispatch
  /-- Environment: the request of this attempt takes effect at the provider. -/
  | land (attempt : Nat)
  /-- Environment: the request of this attempt is lost and never takes
  effect. A request the process failed to send is one lost at once. -/
  | drop (attempt : Nat)
  /-- Guard: the reply reached the live continuation; record it. -/
  | acknowledge
  /-- Guard: answer a retry from its receipt. -/
  | replay (id : OpId) (kind : Kind)
  /-- Environment: the guard's process dies, or the reply is lost and the
  continuation gives up. Nothing durable changes. -/
  | crash
  /-- Guard: settle the pending intent by observing the provider. -/
  | settle
  /-- Environment: the guard's clock advances. -/
  | advance (elapsed : Nat)
  /-- Caller: record the operation as terminal in the database. -/
  | finish (id : OpId)
  /-- Guard: the caller reports its record terminal; stamp the receipt. -/
  | release (id : OpId)
  /-- Guard: remove a released receipt after the wait. -/
  | retire (id : OpId)
  /-- Operator: restore the SQL database to a snapshot. `done` is the
  callers' records as the snapshot has them. -/
  | restoreSql (done : OpId → Bool)

/-- The guard of each event. -/
def Allowed (cfg : Timing) (s : State) : Event → Prop
  | .begin id kind =>
    s.pending = none ∧ s.receipts id = none ∧ s.done id = false ∧ kind.Current s
  | .dispatch => ∃ i, s.pending = some i ∧ i.dispatched = none ∧ s.running = true
  | .land attempt => ∃ f, s.flights attempt = some f ∧ s.now ≤ cfg.landBy f.sent
  | .drop attempt => ∃ f, s.flights attempt = some f
  | .acknowledge => (∃ i, s.pending = some i) ∧ s.running = true ∧ ∃ out, s.landed = some out
  | .replay id kind => ∃ r, s.receipts id = some r ∧ r.kind = kind
  | .crash => True
  | .settle => ∃ i, s.pending = some i ∧ i.Settleable cfg s.now
  | .advance _ => True
  | .finish id => ∃ r, s.receipts id = some r
  | .release id => ∃ r, s.receipts id = some r ∧ s.done id = true ∧ r.released = none
  | .retire id =>
    ∃ r, s.receipts id = some r ∧ ∃ at_, r.released = some at_ ∧ at_ + cfg.callLag ≤ s.now
  | .restoreSql _ => True

/-! ## Effects -/

/-- What a settlement reads from the provider. A PUT took effect exactly if
the object carries this attempt's number. A DELETE took effect exactly if the
key is empty. An intent that was never dispatched did nothing. -/
def observe (i : Intent) (object : Option Object) : Option Outcome :=
  match i.dispatched with
  | none => none
  | some _ =>
    match i.kind, object with
    | .put _, some o => if o.stamp = i.attempt then some (.stored o.upload) else none
    | .put _, none => none
    | .delete _, none => some .deleted
    | .delete _, some _ => none

/-- The one atomic write that ends an intent: store its receipt, advance the
incarnation if the request took effect, and clear the intent. -/
def State.record (s : State) (i : Intent) : Option Outcome → State
  | some out =>
    { s with
      receipts := s.receipts.set i.id ⟨i.kind, out.result (s.incarnation + 1), none⟩
      incarnation := s.incarnation + 1
      live := out.leavesObject
      pending := none, running := false, landed := none }
  | none =>
    { s with
      receipts := s.receipts.set i.id ⟨i.kind, .notPerformed, none⟩
      pending := none, running := false, landed := none }

/-- The reply a landing request produces. -/
def Flight.outcome (f : Flight) (nextUpload : Nat) : Outcome :=
  match f.kind with
  | .put _ => .stored nextUpload
  | .delete _ => .deleted

/-- The key after the request of `attempt` takes effect at the provider. The
reply is addressed to the pending intent if the attempt is its own. -/
def State.land (s : State) (attempt : Nat) (f : Flight) : State :=
  let reply :=
    match s.pending with
    | some i => if i.attempt = attempt then some (f.outcome s.nextUpload) else s.landed
    | none => s.landed
  match f.kind with
  | .put body =>
    { s with
      object := some (Object.ofUpload body attempt s.nextUpload s.now)
      nextUpload := s.nextUpload + 1
      flights := s.flights.erase attempt
      landings := s.landings + 1
      landed := reply }
  | .delete _ =>
    { s with
      object := none
      flights := s.flights.erase attempt
      landings := s.landings + (if s.object.isSome then 1 else 0)
      landed := reply }

/-- The state after an event. -/
def apply (s : State) : Event → State
  | .begin id kind =>
    { s with pending := some ⟨id, kind, s.attempts, none⟩, attempts := s.attempts + 1,
             running := true }
  | .dispatch =>
    match s.pending with
    | some i =>
      { s with
        pending := some { i with dispatched := some s.now }
        flights := s.flights.set i.attempt ⟨s.now, i.kind⟩
        runs := fun id => if id = i.id then s.runs id + 1 else s.runs id }
    | none => s
  | .land attempt =>
    match s.flights attempt with
    | some f => s.land attempt f
    | none => s
  | .drop attempt => { s with flights := s.flights.erase attempt }
  | .acknowledge =>
    match s.pending, s.landed with
    | some i, some out => s.record i (some out)
    | _, _ => s
  | .replay _ _ => s
  | .crash => { s with running := false }
  | .settle =>
    match s.pending with
    | some i => s.record i (observe i s.object)
    | none => s
  | .advance elapsed => { s with now := s.now + elapsed }
  | .finish id => { s with done := fun j => if j = id then true else s.done j }
  | .release id =>
    match s.receipts id with
    | some r => { s with receipts := s.receipts.set id { r with released := some s.now } }
    | none => s
  | .retire id => { s with receipts := s.receipts.erase id }
  | .restoreSql done => { s with done := done }

/-- One step of the protocol. -/
def Step (cfg : Timing) (s t : State) : Prop :=
  ∃ e, Allowed cfg s e ∧ t = apply s e

/-- Answering a retry from its receipt changes nothing: no provider request,
no new incarnation, no new attempt. -/
theorem replay_changes_nothing (s : State) (id : OpId) (kind : Kind) :
    apply s (.replay id kind) = s :=
  rfl

/-- The guard's state is not a function of the database. A restore replaces
the callers' records and leaves the provider, the requests in flight, the
incarnation, the attempt counter, the pending intent, and the receipts
exactly as they were. -/
theorem restoreSql_keeps_guard (s : State) (done : OpId → Bool) :
    apply s (.restoreSql done) = { s with done := done } :=
  rfl

/-! ## The executable check -/

/-- Why an event is refused. -/
inductive Refusal where
  /-- Begin: another intent is pending; its outcome must be recorded first. -/
  | busy
  /-- Begin: the operation has a receipt; replay it. -/
  | terminal
  /-- Begin: the caller's record of the operation is already terminal. -/
  | finished
  /-- Begin: the deletion names an incarnation that is not the current
  object. -/
  | stale
  /-- No intent is pending. -/
  | noIntent
  /-- Dispatch: the intent was already dispatched. -/
  | alreadyDispatched
  /-- The continuation that began the intent is gone. -/
  | notRunning
  /-- No request of that attempt is in flight. -/
  | noFlight
  /-- Land: the platform bound for this request has passed. -/
  | tooLate
  /-- Acknowledge: no reply has arrived. -/
  | noReply
  /-- No receipt exists for the operation. -/
  | noReceipt
  /-- Replay: the request differs from the one the receipt records. -/
  | changed
  /-- Settle or retire: the wait has not passed. -/
  | tooEarly
  /-- Release: the caller's record is not terminal. -/
  | notFinished
  /-- Release: the receipt was already released. -/
  | alreadyReleased
  /-- Retire: the receipt has not been released. -/
  | notReleased
  deriving DecidableEq, Repr

/-- Decides `Allowed`, with the reason for a refusal. -/
def check (cfg : Timing) (s : State) : Event → Except Refusal Unit
  | .begin id kind =>
    match s.pending, s.receipts id, s.done id with
    | some _, _, _ => .error .busy
    | none, some _, _ => .error .terminal
    | none, none, true => .error .finished
    | none, none, false =>
      match kind with
      | .put _ => .ok ()
      | .delete reviewed =>
        if s.live = true ∧ reviewed = s.incarnation then .ok () else .error .stale
  | .dispatch =>
    match s.pending with
    | none => .error .noIntent
    | some i =>
      match i.dispatched, s.running with
      | some _, _ => .error .alreadyDispatched
      | none, false => .error .notRunning
      | none, true => .ok ()
  | .land attempt =>
    match s.flights attempt with
    | none => .error .noFlight
    | some f => if s.now ≤ cfg.landBy f.sent then .ok () else .error .tooLate
  | .drop attempt =>
    match s.flights attempt with
    | none => .error .noFlight
    | some _ => .ok ()
  | .acknowledge =>
    match s.pending, s.running, s.landed with
    | none, _, _ => .error .noIntent
    | some _, false, _ => .error .notRunning
    | some _, true, none => .error .noReply
    | some _, true, some _ => .ok ()
  | .replay id kind =>
    match s.receipts id with
    | none => .error .noReceipt
    | some r => if r.kind = kind then .ok () else .error .changed
  | .crash => .ok ()
  | .settle =>
    match s.pending with
    | none => .error .noIntent
    | some i =>
      match i.dispatched with
      | none => .ok ()
      | some sent => if sent + cfg.dispatchLag < s.now then .ok () else .error .tooEarly
  | .advance _ => .ok ()
  | .finish id =>
    match s.receipts id with
    | none => .error .noReceipt
    | some _ => .ok ()
  | .release id =>
    match s.receipts id, s.done id with
    | none, _ => .error .noReceipt
    | some _, false => .error .notFinished
    | some r, true =>
      match r.released with
      | some _ => .error .alreadyReleased
      | none => .ok ()
  | .retire id =>
    match s.receipts id with
    | none => .error .noReceipt
    | some r =>
      match r.released with
      | none => .error .notReleased
      | some at_ => if at_ + cfg.callLag ≤ s.now then .ok () else .error .tooEarly
  | .restoreSql _ => .ok ()

/-- The check accepts exactly the allowed events. -/
theorem check_iff (cfg : Timing) (s : State) (e : Event) :
    check cfg s e = .ok () ↔ Allowed cfg s e := by
  cases e with
  | «begin» id kind =>
    simp only [check, Allowed]
    cases s.pending <;> cases s.receipts id <;> cases s.done id <;> cases kind <;>
      simp [Kind.Current]
  | dispatch =>
    simp only [check, Allowed]
    cases s.pending with
    | none => simp
    | some i => cases hd : i.dispatched <;> cases s.running <;> simp [hd]
  | land attempt =>
    simp only [check, Allowed]
    cases s.flights attempt <;> simp
  | drop attempt =>
    simp only [check, Allowed]
    cases s.flights attempt <;> simp
  | acknowledge =>
    simp only [check, Allowed]
    cases s.pending <;> cases s.running <;> cases s.landed <;> simp
  | replay id kind =>
    simp only [check, Allowed]
    cases s.receipts id <;> simp
  | crash => simp [check, Allowed]
  | settle =>
    simp only [check, Allowed]
    cases s.pending with
    | none => simp
    | some i => cases hd : i.dispatched <;> simp [Intent.Settleable, hd]
  | advance elapsed => simp [check, Allowed]
  | finish id =>
    simp only [check, Allowed]
    cases s.receipts id <;> simp
  | release id =>
    simp only [check, Allowed]
    cases s.receipts id with
    | none => simp
    | some r => cases s.done id <;> cases hr : r.released <;> simp [hr]
  | retire id =>
    simp only [check, Allowed]
    cases s.receipts id with
    | none => simp
    | some r => cases hr : r.released <;> simp [hr]
  | restoreSql done => simp [check, Allowed]

/-- One checked step: the state after the event, or the reason it is
refused. -/
def step (cfg : Timing) (s : State) (e : Event) : Except Refusal State :=
  match check cfg s e with
  | .ok () => .ok (apply s e)
  | .error reason => .error reason

/-- Runs events in order and stops at the first refusal, reporting its
position. -/
def replay (cfg : Timing) (s : State) (events : List Event) (index : Nat := 0) :
    Except (Nat × Refusal) State :=
  match events with
  | [] => .ok s
  | e :: rest =>
    match check cfg s e with
    | .ok () => replay cfg (apply s e) rest (index + 1)
    | .error reason => .error (index, reason)

/-- Events the check accepts are a run of the protocol. -/
theorem replay_star {cfg : Timing} {events : List Event} {s t : State} {index : Nat}
    (h : replay cfg s events index = .ok t) : Star (Step cfg) s t := by
  induction events generalizing s index with
  | nil =>
    simp only [replay, Except.ok.injEq] at h
    exact h ▸ .refl s
  | cons e rest ih =>
    simp only [replay] at h
    split at h
    · rename_i accepted
      exact .head ⟨e, (check_iff cfg s e).mp accepted, rfl⟩ (ih h)
    · cases h

end Hub.Effect
