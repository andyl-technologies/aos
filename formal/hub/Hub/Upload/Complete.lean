import Hub.Upload.Session
import Hub.Upload.Reservation

/-!
# The direct-upload protocol

A client asks the Hub to admit an upload of a declared digest and length,
sends the bytes straight to a private staging key, and asks the Hub to
complete. This module is the whole protocol around one final key: every
session that targets the key, each with its SQL row, its journal, and its
staging object; the key's mutation guard; and the reservation that gives one
session at a time the right to promote into the key.

## The stores

Four stores take part, and no step writes two of them. That is the reason
for almost every rule below.

* **SQL** holds the session row (`Hub.Upload.Session`): the authority on how
  the session ended, with the quota and the ticket or slot.
* **The journal** is a Durable Object per upload (a journal row in the
  standalone native runtime). It holds the frozen Complete marker, the abort
  marker, the ledger of staging effects, the verification receipt, the leak
  record, and the settled marker. `Hub.Upload.Journal` specifies its ledger
  in detail; here each staging effect is `idle`, `pending`, or `done`.
* **The provider** holds the staging object, which only this session's
  capabilities and effects touch, and the final object.
* **The guard** of the final key (`Hub.Effect`) sends every request that can
  change the final object. Beside its own state it keeps the reservation
  (`owner`) and one closed-book bit per session (`barred`).

## Complete, step by step

```text
 sql freeze        -> journal freezeJ -> closeBegin .. closeFinish (provider closes staging)
 -> verify (read the closed object: full digest and length)
 -> sql stageVerified            (evidence: the journal's verification receipt)
 -> reserve                      (guard: the key is free and quiet)
 -> sql permit                   (evidence: the reservation; the row is now promoting)
 -> guard begin/dispatch/land/acknowledge   (copy staging to the final key)
 -> sql commit                   (evidence: the guard's receipt says stored)
 -> ack                          (guard releases the reservation, closes the book)
 -> cleanBegin .. cleanFinish    (remove the staging object)
 -> markSettled -> deleteJournal
```

A broker that crashes anywhere simply stops taking steps: it holds no state
the protocol depends on. Whoever continues reads the stores and takes the
next step that is allowed. Every step is refused once done, or changes
nothing when repeated, so an exact replay converges.

## Design decisions

**SQL first, then the journal, then the provider.** A journal marker is
written only on evidence that SQL already holds the matching state
(`freezeJ` needs the frozen row; `retainAbortJ` needs a row on the abort
side). So the journal can never disagree with SQL about how a session ended.

**Commit trusts one thing.** `stageVerified` needs the journal's
verification receipt to equal the admitted digest and length. The receipt is
written by reading the closed staging object. Nothing a client reports is an
input to any guard in this module; `upload` lets a client put any bytes
whatsoever in an open staging object, and the theorems hold for all of them.

**Closing staging must end the capabilities.** `upload` is allowed only
while the staging object is open. That is a requirement on the provider: once
the multipart upload is completed or aborted, a part request under an earlier
capability has no effect. `Hub.Upload.Staging` shows what goes wrong at a
provider without it.

**The reservation is a book the guard opens and closes.** `reserve` opens
it: it needs the key free, no intent pending, and the session's book never
closed. While it is open, no other operation may begin at the key. `ack`
(after commit) and `release` (on the abort side) close it and set `barred`,
so a reservation request that arrives late for a finished session is refused.
`abortSettled` needs the book closed, so an aborted session never holds the
key. `release` is refused while this session's promotion is pending at the
guard: that intent is settled first, by `Hub.Effect`'s settlement.

**From `promoting` the final key decides.** `commit` needs the guard's
receipt for this session's promotion to say *stored*; `rollback` needs it to
say *not performed*. There is no third exit, and no clock in either. A
session whose promotion was never begun is rolled back by beginning the
intent and settling it undispatched, which writes the *not performed* receipt
and thereby refuses any later attempt to begin it.

**Abort owes cleanup, and says so.** `abortSettled` needs the staging
disposition settled (`Sess.disposed`): the cleanup effect is done, or a leak
is recorded with the size observed and no cleanup is outstanding. The same
is required before the journal's settled marker, on the commit side too, so
no session ends with a staging object nobody accounts for.

**The journal is deleted only when nothing is unresolved.** `deleteJournal`
needs the settled marker and no pending close effect; the settled marker
needs a terminal row, the closed book, and the staging disposition settled.

## What backs each guard

A step of SQL is one transaction on the session row; `Hub.Upload.Session`
lists its guards. A step of the journal or of the guard is one turn of a
single-writer store. Each condition that reads *another* store is listed in
`evidenceGuards`; every one is a fact that cannot become false once true, or
cannot become false while the row the transaction compares and swaps is
unchanged. The module's theorems do not assume the evidence is fresh beyond
that: `reserve` in particular accepts a statement about a session that has
since finished, and `barred` is what makes that harmless.

## Theorems

* `Config.standard_valid`: the deployed constants are valid.
* `Sess.sat_iff`: a row predicate holds of a session exactly when it has a row satisfying it.
* `promoteOp_injective`, `promoteOp_even`: distinct sessions have distinct
  promotion operations, none of them a legacy operation.
* `check_iff`: the executable check accepts exactly the allowed steps.
* `run_reaches`: a replay takes only steps of the protocol.
* `evidenceGuards_backed`: every cross-store condition is backed.
-/

namespace Hub.Upload

open Hub.Store (Body)
open Hub.Effect (Kind)

/-! ## Configuration -/

/-- The constants of the upload protocol and of the final key's guard. -/
structure Config where
  /-- The upload protocol's durations. -/
  tm : Timing
  /-- The guard's durations. -/
  guard : Effect.Timing
  deriving Repr

/-- What the constants must satisfy. -/
structure Config.Valid (cfg : Config) : Prop where
  /-- The upload durations are valid. -/
  tm : cfg.tm.Valid
  /-- The guard durations are valid. -/
  guard : cfg.guard.Valid
  /-- The receipt wait the upload protocol counts on is the guard's. -/
  lag : cfg.tm.receiptLag = cfg.guard.callLag

/-- The deployed constants. -/
def Config.standard : Config := ⟨Timing.standard, Effect.Timing.standard⟩

/-- The deployed constants are valid. -/
theorem Config.standard_valid : Config.standard.Valid :=
  ⟨Timing.standard_valid, Effect.Timing.standard_valid, rfl⟩

/-! ## State -/

/-- A session's identity: the deployment, principal, and client operation
identifier, as one number. -/
abbrev SessId := Nat

/-- The guard operation that promotes a session into the final key. Other
writers of the key use odd operation identifiers. -/
def promoteOp (i : Nat) : Nat := 2 * i

/-- Distinct sessions have distinct promotion operations. -/
theorem promoteOp_injective {i j : Nat} (same : promoteOp i = promoteOp j) : i = j := by
  unfold promoteOp at same
  omega

/-- A promotion operation is never a legacy operation. -/
theorem promoteOp_even (i : Nat) : promoteOp i % 2 = 0 ∧ promoteOp i / 2 = i := by
  unfold promoteOp
  omega

/-- The staging object at the provider. -/
inductive Stage where
  /-- A multipart upload in progress, holding these bytes so far. -/
  | «open» (content : Body)
  /-- Completed: an object with these bytes, which no request changes. -/
  | closed (content : Body)
  /-- Aborted or deleted. -/
  | removed
  deriving DecidableEq, Repr

/-- Whether parts can still be uploaded. -/
def Stage.isOpen : Stage → Bool
  | .open _ => true
  | _ => false

/-- The bytes of the completed object, if staging is closed. -/
def Stage.closedBody : Stage → Option Body
  | .closed content => some content
  | _ => none

/-- The stored length. -/
def Stage.size : Stage → Nat
  | .open content | .closed content => content.size
  | .removed => 0

/-- Staging after the provider completes the multipart upload. A removed
upload stays removed. -/
def Stage.close : Stage → Stage
  | .open content => .closed content
  | other => other

/-- A staging effect in the journal's ledger. -/
inductive Eff where
  /-- No attempt is outstanding: none was begun, or the last one was settled
  as not performed. -/
  | idle
  /-- An attempt was dispatched and has no receipt. -/
  | pending
  /-- The effect took place and its receipt is recorded. -/
  | done
  deriving DecidableEq, Repr

/-- Everything about one session, across the stores. -/
structure Sess where
  /-- SQL: the session row, once admitted. -/
  row : Option Row
  /-- Provider: the staging object. -/
  stage : Stage
  /-- Journal `complete/v1`: the frozen Complete marker. -/
  frozenJ : Bool
  /-- Journal `abort/v1`: the abort marker. -/
  abortJ : Bool
  /-- Journal effect `close-stage`. -/
  close : Eff
  /-- Network: a close request that may still take effect. -/
  closeFlight : Bool
  /-- Journal effect `verify-stage`: the digest and length read from the
  closed staging object. -/
  verified : Option Body
  /-- Journal effect `abort-stage`: removal of the staging object. -/
  clean : Eff
  /-- Network: a removal request that may still take effect. -/
  cleanFlight : Bool
  /-- Journal: the staging object recorded as leaked, with its size. -/
  leak : Option Nat
  /-- Journal: the settled marker, `true` for committed and `false` for
  aborted. -/
  settledJ : Option Bool
  /-- Whether the journal has been deleted. -/
  deletedJ : Bool
  deriving DecidableEq, Repr

/-- A session nobody has admitted. -/
def Sess.init : Sess :=
  { row := none, stage := .open ⟨0, 0⟩, frozenJ := false, abortJ := false, close := .idle,
    closeFlight := false, verified := none, clean := .idle, cleanFlight := false, leak := none,
    settledJ := none, deletedJ := false }

/-- Whether the session has a row satisfying a predicate. -/
def Sess.sat (x : Sess) (f : Row → Bool) : Bool :=
  match x.row with
  | some r => f r
  | none => false

/-- A row predicate holds of a session exactly when it has a row satisfying
it. -/
theorem Sess.sat_iff (x : Sess) (f : Row → Bool) :
    x.sat f = true ↔ ∃ r, x.row = some r ∧ f r = true := by
  cases h : x.row <;> simp [Sess.sat, h]

/-- Whether the staging disposition is settled: the removal is done, or a
leak is recorded and no removal is outstanding. -/
def Sess.disposed (x : Sess) : Bool :=
  decide (x.clean = .done) || (x.leak.isSome && decide (x.clean = .idle))

/-- One final key and every session that targets it. -/
structure State where
  /-- The sessions. -/
  sess : SessId → Sess
  /-- The final key's mutation guard, with the provider's side of the key. -/
  guard : Effect.State
  /-- Guard: the session holding the reservation. -/
  owner : Option SessId
  /-- Guard: the sessions whose book is closed. A closed book is never
  reopened. -/
  barred : SessId → Bool

/-- A key nobody has written and no sessions. -/
def State.init : State :=
  { sess := fun _ => Sess.init, guard := Effect.State.init, owner := none,
    barred := fun _ => false }

/-- The state after one session's record changes. -/
def State.put (s : State) (i : SessId) (x : Sess) : State :=
  { s with sess := fun j => if j = i then x else s.sess j }

/-- The state after the guard closes a session's book: the reservation is
released if the session held it, and the session can never reserve again. -/
def State.closeBook (s : State) (i : SessId) : State :=
  { s with
    owner := if s.owner = some i then none else s.owner
    barred := fun j => if j = i then true else s.barred j }

/-! ## Events -/

/-- One step of one actor. -/
inductive Event where
  /-- SQL: admit a session for these bytes. `now` is the admitting process's
  clock. -/
  | admit (i : SessId) (declared : Body) (pins expiresAt now : Nat)
  /-- SQL: one transition of the session row, with its cross-store
  evidence. -/
  | sql (i : SessId) (op : Op)
  /-- Client: upload parts under its capabilities, leaving these bytes in
  the open staging object. -/
  | upload (i : SessId) (content : Body)
  /-- Journal: retain the frozen Complete marker. -/
  | freezeJ (i : SessId)
  /-- Journal and provider: begin the close effect and send the request. -/
  | closeBegin (i : SessId)
  /-- Environment: the close request takes effect. -/
  | closeLand (i : SessId)
  /-- Environment: the close request is lost. -/
  | closeDrop (i : SessId)
  /-- Journal: record the close as done, having seen the closed object. -/
  | closeFinish (i : SessId)
  /-- Journal: settle a close that can no longer land as not performed. -/
  | closeGiveUp (i : SessId)
  /-- Journal: read the closed staging object and record its digest and
  length. -/
  | verify (i : SessId)
  /-- Guard: reserve the final key for a session. -/
  | reserve (i : SessId)
  /-- Guard: one step of the final key's mutation guard. -/
  | guard (e : Effect.Event)
  /-- Guard: the commit is acknowledged; close the session's book. -/
  | ack (i : SessId)
  /-- Guard: the session is on the abort side; close its book. -/
  | release (i : SessId)
  /-- Journal: retain the abort marker. -/
  | retainAbortJ (i : SessId)
  /-- Journal and provider: begin removing the staging object. -/
  | cleanBegin (i : SessId)
  /-- Environment: the removal takes effect. -/
  | cleanLand (i : SessId)
  /-- Environment: the removal request is lost. -/
  | cleanDrop (i : SessId)
  /-- Journal: record the removal as done, having seen the object gone. -/
  | cleanFinish (i : SessId)
  /-- Journal: settle a removal that can no longer land as not performed. -/
  | cleanGiveUp (i : SessId)
  /-- Journal: record the staging object as leaked, with its size. -/
  | recordLeak (i : SessId) (size : Nat)
  /-- Journal: retain the settled marker. -/
  | markSettled (i : SessId)
  /-- Journal: the cleanup alarm deletes the journal. -/
  | deleteJournal (i : SessId)

/-- Why a step is refused. -/
inductive Denial where
  /-- The session row refused the transition. -/
  | row (why : Refusal)
  /-- The final key's guard refused the step. -/
  | guard (why : Effect.Refusal)
  /-- The session is already admitted. -/
  | sessionExists
  /-- The session was never admitted. -/
  | noSession
  /-- The admission would already be expired. -/
  | expired
  /-- The other store does not hold what the transition needs. -/
  | evidenceMissing
  /-- The staging upload is closed or removed; the capability has no
  effect. -/
  | stagingNotOpen
  /-- The journal has been deleted. -/
  | journalDeleted
  /-- The journal holds an abort marker. -/
  | abortRetained
  /-- The Complete request is not frozen. -/
  | notFrozen
  /-- The effect has an attempt outstanding or is done. -/
  | effectNotIdle
  /-- The effect has no attempt outstanding. -/
  | effectNotPending
  /-- A pending effect blocks deletion. -/
  | effectPending
  /-- No request is in flight. -/
  | notInFlight
  /-- The request may still take effect. -/
  | stillInFlight
  /-- The request took effect; record it instead. -/
  | effectLanded
  /-- The staging object is not closed. -/
  | stagingNotClosed
  /-- The staging object is still there. -/
  | stagingPresent
  /-- The staging object is already gone. -/
  | stagingRemoved
  /-- The session's book at the guard is closed. -/
  | bookClosed
  /-- The final key is reserved, or not reserved for this operation. -/
  | keyReserved
  /-- The final key has an intent pending. -/
  | keyBusy
  /-- The session is not committed. -/
  | notCommitted
  /-- The session is not on the abort side. -/
  | notAborting
  /-- The session's promotion is pending at the guard. -/
  | promotionPending
  /-- The session is neither aborting nor finished. -/
  | notWinding
  /-- A leak is already recorded. -/
  | leakRecorded
  /-- The recorded size is not the staging object's. -/
  | sizeMismatch
  /-- The journal is already settled. -/
  | alreadySettled
  /-- The journal is not settled. -/
  | notSettled
  /-- The session row is not terminal. -/
  | notTerminal
  /-- The guard has not closed the session's book. -/
  | notAcknowledged
  /-- The staging disposition is not settled. -/
  | notDisposed
  deriving DecidableEq, Repr

/-! ## Guards -/

/-- The cross-store evidence a row transition needs. -/
def evidence (s : State) (i : SessId) (r : Row) : Op → Bool
  | .stageVerified _ _ _ => decide ((s.sess i).verified = some r.declared)
  | .permit _ _ _ => decide (s.owner = some i)
  | .commit _ incarnation upload =>
    decide ((s.guard.receipts (promoteOp i)).map (·.result) = some (.stored incarnation upload))
  | .rollback _ =>
    decide ((s.guard.receipts (promoteOp i)).map (·.result) = some .notPerformed)
  | .abortSettled _ => s.barred i && (s.sess i).disposed
  | _ => true

/-- What the reservation requires of a guard step. A promotion may begin
only for the session that holds the reservation, while its row is
`promoting`, as a PUT of the closed staging object's bytes. Any other
operation may begin only while the key is not reserved. A promotion's caller
record is marked terminal only when the session row is. A database restore
is outside this module. -/
def guardSide (s : State) : Effect.Event → Bool
  | .begin id kind =>
    if id % 2 = 0 then
      decide (s.owner = some (id / 2)) &&
        (s.sess (id / 2)).sat (fun r => decide (r.phase = .promoting)) &&
        decide ((s.sess (id / 2)).stage.closedBody.map Kind.put = some kind)
    else decide (s.owner = none)
  | .finish id => decide (id % 2 = 1) || (s.sess (id / 2)).sat (fun r => r.phase.terminal)
  | .restoreSql _ => false
  | _ => true

/-- The conditions of every step other than `sql` and `guard`, with the
reason each one fails, in the order they are reported. -/
def conditions (s : State) : Event → List (Bool × Denial)
  | .admit i _ _ expiresAt now =>
    [(decide ((s.sess i).row = none), .sessionExists), (decide (now < expiresAt), .expired)]
  | .upload i _ => [((s.sess i).stage.isOpen, .stagingNotOpen)]
  | .freezeJ i =>
    [(!(s.sess i).deletedJ, .journalDeleted), (!(s.sess i).abortJ, .abortRetained),
     ((s.sess i).sat (·.frozen), .notFrozen)]
  | .closeBegin i =>
    [(!(s.sess i).deletedJ, .journalDeleted), ((s.sess i).frozenJ, .notFrozen),
     (!(s.sess i).abortJ, .abortRetained), (decide ((s.sess i).close = .idle), .effectNotIdle)]
  | .closeLand i => [((s.sess i).closeFlight, .notInFlight)]
  | .closeDrop i => [((s.sess i).closeFlight, .notInFlight)]
  | .closeFinish i =>
    [(!(s.sess i).deletedJ, .journalDeleted),
     (decide ((s.sess i).close = .pending), .effectNotPending),
     ((s.sess i).stage.closedBody.isSome, .stagingNotClosed)]
  | .closeGiveUp i =>
    [(!(s.sess i).deletedJ, .journalDeleted),
     (decide ((s.sess i).close = .pending), .effectNotPending),
     (!(s.sess i).closeFlight, .stillInFlight),
     ((s.sess i).stage.closedBody.isNone, .effectLanded)]
  | .verify i =>
    [(!(s.sess i).deletedJ, .journalDeleted),
     (decide ((s.sess i).close = .done), .stagingNotClosed),
     ((s.sess i).stage.closedBody.isSome, .stagingNotClosed)]
  | .reserve i =>
    [((s.sess i).row.isSome, .noSession), (!s.barred i, .bookClosed),
     (decide (s.owner = none), .keyReserved), (s.guard.pending.isNone, .keyBusy)]
  | .ack i => [((s.sess i).sat (fun r => decide (r.phase = .committed)), .notCommitted)]
  | .release i =>
    [((s.sess i).sat (·.phase.abortSide), .notAborting),
     (decide (s.guard.pending.map (·.id) ≠ some (promoteOp i)), .promotionPending)]
  | .retainAbortJ i =>
    [(!(s.sess i).deletedJ, .journalDeleted), ((s.sess i).sat (·.phase.abortSide), .notAborting)]
  | .cleanBegin i =>
    [(!(s.sess i).deletedJ, .journalDeleted), (decide ((s.sess i).clean = .idle), .effectNotIdle),
     ((s.sess i).leak.isNone, .leakRecorded),
     ((s.sess i).abortJ || (s.sess i).sat (fun r => decide (r.phase = .committed)), .notWinding)]
  | .cleanLand i => [((s.sess i).cleanFlight, .notInFlight)]
  | .cleanDrop i => [((s.sess i).cleanFlight, .notInFlight)]
  | .cleanFinish i =>
    [(!(s.sess i).deletedJ, .journalDeleted),
     (decide ((s.sess i).clean = .pending), .effectNotPending),
     (decide ((s.sess i).stage = .removed), .stagingPresent)]
  | .cleanGiveUp i =>
    [(!(s.sess i).deletedJ, .journalDeleted),
     (decide ((s.sess i).clean = .pending), .effectNotPending),
     (!(s.sess i).cleanFlight, .stillInFlight),
     (decide ((s.sess i).stage ≠ .removed), .effectLanded)]
  | .recordLeak i size =>
    [((s.sess i).sat (·.phase.winding), .notWinding),
     (decide ((s.sess i).clean = .idle), .effectNotIdle),
     (decide ((s.sess i).stage ≠ .removed), .stagingRemoved),
     ((s.sess i).leak.isNone, .leakRecorded),
     (decide (size = (s.sess i).stage.size), .sizeMismatch)]
  | .markSettled i =>
    [(!(s.sess i).deletedJ, .journalDeleted), ((s.sess i).settledJ.isNone, .alreadySettled),
     ((s.sess i).sat (·.phase.terminal), .notTerminal), (s.barred i, .notAcknowledged),
     ((s.sess i).disposed, .notDisposed)]
  | .deleteJournal i =>
    [(!(s.sess i).deletedJ, .journalDeleted), ((s.sess i).settledJ.isSome, .notSettled),
     (decide ((s.sess i).close ≠ .pending), .effectPending)]
  | .sql _ _ => []
  | .guard _ => []

/-- The guard of each step. A row transition needs the row to accept it and
the evidence to be there. A guard step needs the reservation's consent and
the guard's own. Every other step needs each of its `conditions`. -/
def Allowed (cfg : Config) (s : State) : Event → Prop
  | .sql i op =>
    match (s.sess i).row with
    | some r => r.Can cfg.tm op ∧ evidence s i r op = true
    | none => False
  | .guard e => guardSide s e = true ∧ Effect.Allowed cfg.guard s.guard e
  | e => ∀ c ∈ conditions s e, c.1 = true

/-! ## Effects -/

/-- The state after a step. -/
def apply (cfg : Config) (s : State) : Event → State
  | .admit i declared pins expiresAt _ =>
    s.put i { s.sess i with row := some (Row.admit declared pins expiresAt) }
  | .sql i op =>
    match (s.sess i).row with
    | some r => s.put i { s.sess i with row := some (r.after cfg.tm op) }
    | none => s
  | .upload i content => s.put i { s.sess i with stage := .open content }
  | .freezeJ i => s.put i { s.sess i with frozenJ := true }
  | .closeBegin i => s.put i { s.sess i with close := .pending, closeFlight := true }
  | .closeLand i =>
    s.put i { s.sess i with stage := (s.sess i).stage.close, closeFlight := false }
  | .closeDrop i => s.put i { s.sess i with closeFlight := false }
  | .closeFinish i => s.put i { s.sess i with close := .done }
  | .closeGiveUp i => s.put i { s.sess i with close := .idle }
  | .verify i => s.put i { s.sess i with verified := (s.sess i).stage.closedBody }
  | .reserve i => { s with owner := some i }
  | .guard e => { s with guard := Effect.apply s.guard e }
  | .ack i => s.closeBook i
  | .release i => s.closeBook i
  | .retainAbortJ i => s.put i { s.sess i with abortJ := true }
  | .cleanBegin i => s.put i { s.sess i with clean := .pending, cleanFlight := true }
  | .cleanLand i => s.put i { s.sess i with stage := .removed, cleanFlight := false }
  | .cleanDrop i => s.put i { s.sess i with cleanFlight := false }
  | .cleanFinish i => s.put i { s.sess i with clean := .done }
  | .cleanGiveUp i => s.put i { s.sess i with clean := .idle }
  | .recordLeak i size => s.put i { s.sess i with leak := some size }
  | .markSettled i =>
    s.put i
      { s.sess i with
        settledJ := some ((s.sess i).sat (fun r => decide (r.phase = .committed))) }
  | .deleteJournal i => s.put i { s.sess i with deletedJ := true }

/-- One step of the protocol. -/
def Step (cfg : Config) (s t : State) : Prop :=
  ∃ e, Allowed cfg s e ∧ t = apply cfg s e

/-! ## The executable check -/

/-- Decides `Allowed`, with the reason for a refusal. -/
def check (cfg : Config) (s : State) : Event → Except Denial Unit
  | .sql i op =>
    match (s.sess i).row with
    | none => .error .noSession
    | some r =>
      match r.check cfg.tm op with
      | .error why => .error (.row why)
      | .ok () => if evidence s i r op then .ok () else .error .evidenceMissing
  | .guard e =>
    if guardSide s e then
      match Effect.check cfg.guard s.guard e with
      | .ok () => .ok ()
      | .error why => .error (.guard why)
    else .error .keyReserved
  | e => firstFailure (conditions s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff (cfg : Config) (s : State) (e : Event) :
    check cfg s e = .ok () ↔ Allowed cfg s e := by
  cases e with
  | sql i op =>
    simp only [check, Allowed]
    cases (s.sess i).row with
    | none => simp
    | some r =>
      have decided := Row.check_iff cfg.tm r op
      cases verdict : r.check cfg.tm op with
      | error why =>
        rw [verdict] at decided
        simp only [reduceCtorEq, false_iff] at decided
        simp [verdict, decided]
      | ok u =>
        cases u
        rw [verdict] at decided
        simp only [true_iff] at decided
        cases found : evidence s i r op <;> simp [verdict, decided, found]
  | guard e =>
    simp only [check, Allowed]
    have decided := Effect.check_iff cfg.guard s.guard e
    cases guardSide s e with
    | false => simp
    | true =>
      cases verdict : Effect.check cfg.guard s.guard e with
      | error why =>
        rw [verdict] at decided
        simp only [reduceCtorEq, false_iff] at decided
        simp [decided]
      | ok u =>
        cases u
        rw [verdict] at decided
        simp only [true_iff] at decided
        simp [decided]
  | _ => simp only [check, Allowed, firstFailure_ok]

/-- Runs steps in order. A refused step changes nothing and the run
continues, so the result has a verdict for every step. -/
def run (cfg : Config) (s : State) : List Event → List (Except Denial Unit) × State
  | [] => ([], s)
  | e :: rest =>
    match check cfg s e with
    | .ok () =>
      let out := run cfg (apply cfg s e) rest
      (.ok () :: out.1, out.2)
    | .error why =>
      let out := run cfg s rest
      (.error why :: out.1, out.2)

/-- A replay takes only steps of the protocol: its final state is reachable
from its first. -/
theorem run_reaches (cfg : Config) (s : State) (events : List Event) :
    Star (Step cfg) s (run cfg s events).2 := by
  induction events generalizing s with
  | nil => exact .refl s
  | cons e rest ih =>
    simp only [run]
    cases verdict : check cfg s e with
    | error why => exact ih s
    | ok u =>
      cases u
      exact .head ⟨e, (check_iff cfg s e).mp verdict, rfl⟩ (ih _)

/-! ## What backs the cross-store conditions -/

open Hub.Sql in
/-- One declaration per condition that a step of one store reads from
another. -/
def evidenceGuards : List GuardDecl :=
  [ ⟨"freezeJ", "SQL holds the frozen Complete request", .stableFact,
      "direct_upload_completion_intents: a frozen request stays frozen"⟩,
    ⟨"sql stageVerified", "the journal's verification receipt equals the admitted bytes",
      .stableFact, "journal effect verify-stage: the closed object never changes"⟩,
    ⟨"reserve", "the session was admitted", .stableFact,
      "direct_upload_sessions: a row is never deleted while its journal exists"⟩,
    ⟨"sql permit", "the guard holds the reservation for this session", .stableFact,
      "guard owner: released only for a committed or abort-side row, which the CAS excludes"⟩,
    ⟨"guard begin", "the row is promoting", .stableFact,
      "the signed permission, and the absence of this operation's receipt at the guard"⟩,
    ⟨"sql commit / rollback", "the guard's receipt for this session's promotion", .stableFact,
      "guard receipt: retired only after the row is terminal and acknowledged"⟩,
    ⟨"ack", "the row is committed", .stableFact, "direct_upload_sessions: terminal"⟩,
    ⟨"release, retainAbortJ", "the row is on the abort side", .stableFact,
      "direct_upload_sessions: the abort side is never left"⟩,
    ⟨"cleanBegin", "the abort marker, or a committed row", .stableFact,
      "journal abort/v1; direct_upload_sessions: terminal"⟩,
    ⟨"sql abortSettled, markSettled", "the book is closed and staging is disposed", .stableFact,
      "guard barred bit; journal: a done cleanup or a recorded leak blocks further cleanup"⟩ ]

/-- Every cross-store condition is backed. -/
theorem evidenceGuards_backed : Hub.Sql.allBacked evidenceGuards = true := by decide

end Hub.Upload
