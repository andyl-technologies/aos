import Hub.Upload.RestoreGuard
import Hub.Upload.LifecycleLiveness

/-!
# Direct uploads as one protocol

`Hub.Upload.Complete` is the protocol around one final key with the session
row, the journal, the staging object, and the guard. Beside it stand the
promotion token (`Hub.Upload.Token`), a database restore seen from one
session (`Hub.Upload.Restore`), the staging upload's own lifecycle
(`Hub.Upload.Lifecycle`), and the product over final keys
(`Hub.Upload.Keys`). This module is the one protocol that has all of them at
once: any number of sessions on any number of final keys, each with its row,
its journal and staging upload, and its book at the key's guard; one SQL
database that can be snapshotted and restored; and the slot pool the
sessions draw on.

## The stores

* **SQL** (`Tables`): the session rows, the slot pool, and the list of
  admitted identifiers. A backup captures exactly this, together with the
  callers' terminal marks that `Hub.Effect` keeps on SQL's behalf. A restore
  replaces exactly this.
* **The journal and the provider's staging area**, one per session
  (`Hub.Upload.Lifecycle.State`): the create, close, removal, and sweep
  effects, the parts, the verification receipt, the leak record. The settled
  marker and the deletion tombstone are kept beside it.
* **The guard of each final key**: `Hub.Effect`'s state, the session that
  holds the reservation, the token recorded for each session, and how each
  session's book was closed (`Closure`).
* **The network**: every promotion token signed so far.
* **The operator**: the backups.

No step writes two stores. A step of one store that reads another reads a
fact that cannot become false, and after a restore the facts that cannot
become false are the guard's.

## The book

What the guard knows of one session is its *book* (`book`), read from the
guard's own storage: closed with a closure record; or the promotion's
standing in `Hub.Effect` (pending, stored with the incarnation and upload
version of the receipt, or refused); or reserved; or unopened. A book only
moves forwards, whatever the database does (`Hub.Upload.WholeBook`).

## The rules

**The row follows the book.** `commit` needs the book to say the final key
holds the row's admitted bytes, and copies the incarnation and upload
version from it. `adopt` is the same step for a row that a restore left in
an earlier live phase: it becomes committed without touching the provider.
`rollback` needs the book to show the promotion will never be performed for
these bytes. `abortSettled` needs the book closed without these bytes and
the journal settled.

**The guard closes the book before it forgets.** A promotion's caller record
is marked terminal (`finish`) only after the guard has closed the session's
book. `Hub.Effect` retires a receipt only after that mark, so a receipt is
never retired while it is the only record of what the promotion did. The
rule this replaces marked the record on the row's word; a restore then lets
a stored promotion vanish (`Rules.finishOnRow`,
`Hub.Upload.WholeSafety.early_finish_forgets`).

**Release needs the book's consent.** The reservation is released on the
abort side only when no token is recorded for the session, or its promotion
was refused; a pending promotion is settled first and a stored one is never
released as an abort. A session the database has no row for gives the key
back the same way. The rule this replaces read the row alone
(`Rules.releaseOnRow`, `Hub.Upload.WholeSafety.row_release_strands_bytes`).

**An object nobody can commit is recorded.** `orphan` closes a book that
says stored when the database has no row for the session, or a row for
other bytes, and re-marks an acknowledged book whose row a restore removed.
The closure record then says the object belongs to no session.

**The journal follows the guard.** The settled marker is written when the
book is closed and the staging upload is disposed of, and records whether
the book says committed. The row's abort is finished only after it. A
journal that winds down takes its evidence from the row when the row says
abort, and from the book or the row's absence otherwise.

**A restore** replaces the tables with a backup's and hands each guard the
backup's terminal marks through `Hub.Effect`'s own `restoreSql`. Nothing
else changes.

## Slots

`admit` takes one slot from the pool and is refused when none is free. The
transition that makes a row terminal returns it. The pool and the rows are
in the same database, so a restore keeps them consistent.

## What backs each guard

A row transition is one transaction: its own guards are those of
`Hub.Upload.Session`, and `guards` lists the cross-store conditions with
what keeps each true. A guard step is one turn of a single-writer store. A
journal step is one turn of the journal.

## The session's admission deadline

`Setup.expiry` gives each session identifier its admission deadline. It is a
function of the identifier, so a session admitted again after a restore has
the deadline its journal already uses for part capabilities.

## Theorems

* `set1_same`, `set1_other`, `set2_same`, `set2_other`: updating one key, or one
  session of one key, changes that entry only.
* `inner_iff`: the component checks accept exactly the component guards.
* `check_iff`: the executable check accepts exactly the allowed steps.
* `run_reaches`: a replay takes only steps of the protocol.
* `guards_backed`: every cross-store condition is backed.
-/

namespace Hub.Upload.Whole

open Hub.Store (Body)
open Hub.Upload.Token (Token)

/-! ## Configuration -/

/-- A final key. -/
abbrev Key := Nat

/-- Which of the two rules that a restore forces are replaced by the rule
they supersede. Both are `false` in the protocol; the theorems assume so,
and each counterexample sets one. -/
structure Rules where
  /-- Mark a promotion's caller record terminal once the session row is
  terminal, instead of once the guard has closed the book. -/
  finishOnRow : Bool
  /-- Release the reservation when the row is on the abort side and no
  promotion is pending, instead of on the book. -/
  releaseOnRow : Bool
  deriving DecidableEq, Repr

/-- The protocol's own rules. -/
def Rules.strict : Rules := ⟨false, false⟩

/-- The constants, the provider's class, the signature scheme, the slot
pool's size, and the rules. -/
structure Setup where
  /-- The upload and guard constants. -/
  cfg : Config
  /-- The longest a part request the staging provider accepted takes to
  complete or fail. -/
  partTimeout : Nat
  /-- Whether a part request has no effect on a completed or aborted staging
  upload. -/
  qualified : Bool
  /-- Whether a journal waits out the part capabilities before it closes or
  removes a staging upload. -/
  waits : Bool
  /-- The admission deadline of each session identifier. -/
  expiry : Key → SessId → Nat
  /-- Whether a token that verifies is necessarily one that SQL signed. -/
  unforgeable : Bool
  /-- The number of slots in the pool. -/
  slots : Nat
  /-- The rules in force. -/
  rules : Rules

/-- The staging constants of one session. -/
def Setup.stage (su : Setup) (k : Key) (i : SessId) : Lifecycle.Setup :=
  ⟨su.cfg.tm, su.partTimeout, su.expiry k i, su.qualified, su.waits⟩

/-- What the theorems assume of a setup. -/
structure Setup.Valid (su : Setup) : Prop where
  /-- The constants are valid. -/
  cfg : su.cfg.Valid
  /-- The staging provider is qualified, or the journals wait. -/
  safe : su.qualified = true ∨ su.waits = true
  /-- Signatures cannot be forged. -/
  unforgeable : su.unforgeable = true
  /-- The protocol's own rules are in force. -/
  strict : su.rules = .strict

/-- The deployed constants, a qualified provider, an unforgeable scheme,
every admission expiring at 1000, and a pool of four slots. -/
def Setup.standard : Setup :=
  { cfg := Config.standard, partTimeout := 300, qualified := true, waits := false,
    expiry := fun _ _ => 1000, unforgeable := true, slots := 4, rules := .strict }

/-- The deployed setup is valid. -/
theorem Setup.standard_valid : Setup.standard.Valid :=
  ⟨Config.standard_valid, .inl rfl, rfl, rfl⟩

/-! ## The guard's book -/

/-- How the guard closed a session's book. -/
inductive Closure where
  /-- The commit was acknowledged: the final key holds these bytes, stored
  as this incarnation and upload version. -/
  | acked (body : Body) (incarnation upload : Nat)
  /-- The final key holds these bytes and the database has no session that
  can commit them. This is the record of an object nobody owns. -/
  | orphan (body : Body) (incarnation upload : Nat)
  /-- Closed on the abort side. -/
  | aborted
  deriving DecidableEq, Repr

/-- Whether the closure records an object nobody owns. -/
def Closure.isOrphan : Closure → Bool
  | .orphan _ _ _ => true
  | _ => false

/-- What the guard knows of one session. -/
inductive Book where
  /-- The session never reserved the key. -/
  | unopened
  /-- The session holds the reservation; its promotion has not begun. -/
  | reserved
  /-- The promotion's intent is pending, for these bytes. -/
  | pending (body : Body)
  /-- The promotion took effect: the final key holds these bytes as this
  incarnation and upload version. The session still holds the reservation. -/
  | stored (body : Body) (incarnation upload : Nat)
  /-- The promotion did not take effect and never will. The session still
  holds the reservation. -/
  | refused
  /-- Closed with these bytes at the final key. -/
  | closedCommitted (body : Body) (incarnation upload : Nat)
  /-- Closed on the abort side. -/
  | closedAborted
  deriving DecidableEq, Repr

/-- The book a closure record gives. -/
def Closure.book : Closure → Book
  | .acked body incarnation upload | .orphan body incarnation upload =>
    .closedCommitted body incarnation upload
  | .aborted => .closedAborted

/-- Whether the book is closed. -/
def Book.closed : Book → Bool
  | .closedCommitted _ _ _ | .closedAborted => true
  | _ => false

/-- Whether the session holds the final key's reservation. -/
def Book.holds : Book → Bool
  | .reserved | .pending _ | .stored _ _ _ | .refused => true
  | _ => false

/-- What the guard recorded at the final key for the session: the bytes, the
incarnation, and the upload version. -/
def Book.final : Book → Option (Body × Nat × Nat)
  | .stored body incarnation upload | .closedCommitted body incarnation upload =>
    some (body, incarnation, upload)
  | _ => none

/-- The bytes of the token the guard recorded. -/
def Book.named : Book → Option Body
  | .pending body | .stored body _ _ | .closedCommitted body _ _ => some body
  | _ => none

/-- Whether the promotion took effect and the book is still open. -/
def Book.isStored : Book → Bool
  | .stored _ _ _ => true
  | _ => false

/-- Whether the book shows that a promotion of `body` will never be
performed: it was refused, the book is closed as aborted, or the book
recorded other bytes. -/
def Book.gaveUp (book : Book) (body : Body) : Bool :=
  match book with
  | .refused | .closedAborted => true
  | .stored other _ _ | .closedCommitted other _ _ => other != body
  | _ => false

/-- Whether the book is closed without `body` at the final key. -/
def Book.doneWithout (book : Book) (body : Body) : Bool :=
  match book with
  | .closedAborted => true
  | .closedCommitted other _ _ => other != body
  | _ => false

/-- What `Hub.Effect` holds of one session's promotion. -/
inductive Stand where
  /-- No intent and no receipt. -/
  | absent
  /-- The intent is pending, for these bytes. -/
  | pending (body : Body)
  /-- The receipt says these bytes were stored, as this incarnation and
  upload version. -/
  | stored (body : Body) (incarnation upload : Nat)
  /-- The receipt says the promotion did not take effect. -/
  | refused
  deriving DecidableEq, Repr

/-- The standing a receipt gives. -/
def ofReceipt : Option Effect.Receipt → Stand
  | none => .absent
  | some rc =>
    match rc.kind, rc.result with
    | .put body, .stored incarnation upload => .stored body incarnation upload
    | _, _ => .refused

/-- The standing a pending intent gives, if it is a PUT. -/
def ofIntent (p : Effect.Intent) : Stand :=
  match p.kind with
  | .put body => .pending body
  | .delete _ => .absent

/-- The standing of session `i`'s promotion, read from the guard. -/
def stand (g : Effect.State) (i : SessId) : Stand :=
  match g.pending with
  | some p => if p.id = promoteOp i then ofIntent p else ofReceipt (g.receipts (promoteOp i))
  | none => ofReceipt (g.receipts (promoteOp i))

/-! ## State -/

/-- What a backup of the SQL database captures of the upload tables. -/
structure Tables where
  /-- The session rows. -/
  rows : Key → SessId → Option Row
  /-- The slots not held by any session. -/
  free : Nat
  /-- The identifiers of the rows, most recently admitted first. -/
  ids : List (Key × SessId)

/-- One backup: the tables, and the callers' terminal marks that each
guard's `Hub.Effect` state keeps on SQL's behalf. -/
structure Snap where
  /-- The upload tables. -/
  tables : Tables
  /-- The terminal marks, per final key. -/
  done : Key → Effect.OpId → Bool

/-- Every store of the protocol. -/
structure State where
  /-- SQL: the upload tables. -/
  sql : Tables
  /-- Journal and provider: each session's staging upload and its ledger. -/
  life : Key → SessId → Lifecycle.State
  /-- Journal: the settled marker, `true` when the book says committed. -/
  settled : Key → SessId → Option Bool
  /-- Journal: whether the journal was deleted, leaving its tombstone. -/
  deleted : Key → SessId → Bool
  /-- Guard: `Hub.Effect`'s state for each final key. -/
  guard : Key → Effect.State
  /-- Guard: the session holding each key's reservation. -/
  owner : Key → Option SessId
  /-- Guard: how each session's book was closed. Never removed. -/
  closed : Key → SessId → Option Closure
  /-- Guard: the token recorded with each session's promotion. Never
  removed or replaced. -/
  recorded : Key → SessId → Option Token
  /-- Network: every token signed so far. -/
  issued : List Token
  /-- Operator: the backups, oldest first. -/
  snaps : List Snap

/-- No sessions, every key unwritten, a full pool, no backups. -/
def State.init (su : Setup) : State :=
  { sql := ⟨fun _ _ => none, su.slots, []⟩, life := fun _ _ => .init,
    settled := fun _ _ => none, deleted := fun _ _ => false, guard := fun _ => .init,
    owner := fun _ => none, closed := fun _ _ => none, recorded := fun _ _ => none,
    issued := [], snaps := [] }

/-- A per-key table with one key's entry replaced. -/
def set1 {α : Type} (f : Key → α) (k : Key) (x : α) : Key → α :=
  fun k' => if k' = k then x else f k'

/-- A per-session table with one session's entry replaced. -/
def set2 {α : Type} (f : Key → SessId → α) (k : Key) (i : SessId) (x : α) : Key → SessId → α :=
  fun k' i' => if k' = k ∧ i' = i then x else f k' i'

/-- The replaced entry reads as the new value. -/
@[simp] theorem set1_same {α : Type} (f : Key → α) (k : Key) (x : α) : set1 f k x k = x := by
  simp [set1]

/-- Every other key reads as before. -/
theorem set1_other {α : Type} (f : Key → α) {k k' : Key} (x : α) (other : k' ≠ k) :
    set1 f k x k' = f k' := by
  simp [set1, other]

/-- The replaced entry reads as the new value. -/
@[simp] theorem set2_same {α : Type} (f : Key → SessId → α) (k : Key) (i : SessId) (x : α) :
    set2 f k i x k i = x := by
  simp [set2]

/-- Every other session reads as before. -/
theorem set2_other {α : Type} (f : Key → SessId → α) {k k' : Key} {i i' : SessId} (x : α)
    (other : ¬(k' = k ∧ i' = i)) : set2 f k i x k' i' = f k' i' := by
  simp [set2, other]

/-- The book of session `i` at key `k`: its closure record, else its
promotion's standing, else whether it holds the reservation. -/
def book (s : State) (k : Key) (i : SessId) : Book :=
  match s.closed k i with
  | some c => c.book
  | none =>
    match stand (s.guard k) i with
    | .pending body => .pending body
    | .stored body incarnation upload => .stored body incarnation upload
    | .refused => .refused
    | .absent => if s.owner k = some i then .reserved else .unopened

/-- Whether the session has a row satisfying a predicate. -/
def State.rowIs (s : State) (k : Key) (i : SessId) (f : Row → Bool) : Bool :=
  match s.sql.rows k i with
  | some r => f r
  | none => false

/-- The state after the guard closes a session's book: the closure is
recorded, and the reservation is released if the session held it. -/
def State.closeBook (s : State) (k : Key) (i : SessId) (c : Closure) : State :=
  { s with
    closed := set2 s.closed k i (some c)
    owner := set1 s.owner k (if s.owner k = some i then none else s.owner k) }

/-! ## Events -/

/-- One step of one actor. -/
inductive Event where
  /-- SQL: admit a session for these bytes, taking a slot. `now` is the
  admitting process's clock. -/
  | admit (k : Key) (i : SessId) (declared : Body) (pins now : Nat)
  /-- SQL: one transition of the session row, with its evidence. A `permit`
  also signs the promotion token. -/
  | sql (k : Key) (i : SessId) (op : Op)
  /-- SQL: commit a live row on the book's record that the final key holds
  its bytes, whatever phase a restore left it in. -/
  | adopt (k : Key) (i : SessId) (incarnation upload : Nat)
  /-- Journal, provider, or sweeper: one step of the staging upload's own
  lifecycle that needs nothing from another store. -/
  | stage (k : Key) (i : SessId) (e : Lifecycle.Event)
  /-- Journal: retain the frozen Complete marker. -/
  | freezeJ (k : Key) (i : SessId)
  /-- Journal: the promotion took effect; start cleaning up. -/
  | promotedJ (k : Key) (i : SessId)
  /-- Journal: retain the abort marker and start winding down. -/
  | wind (k : Key) (i : SessId)
  /-- Journal: retain the settled marker, from the closed book. -/
  | markSettled (k : Key) (i : SessId)
  /-- Journal: the cleanup alarm deletes the journal, leaving a tombstone. -/
  | deleteJournal (k : Key) (i : SessId)
  /-- Environment: the staging provider's clock advances. -/
  | tick (elapsed : Nat)
  /-- Guard: reserve the final key for a session. -/
  | reserve (k : Key) (i : SessId)
  /-- Guard: validate a presented token, record it, and begin the
  promotion. -/
  | promote (k : Key) (tok : Token)
  /-- SQL: sign the permission of a `promoting` row again. -/
  | reissue (k : Key) (i : SessId) (now : Nat)
  /-- Guard: one step of the final key's mutation guard. -/
  | guard (k : Key) (e : Effect.Event)
  /-- Guard: the commit is acknowledged; close the session's book. -/
  | ack (k : Key) (i : SessId)
  /-- Guard: close the session's book on the abort side. -/
  | release (k : Key) (i : SessId)
  /-- Guard: record that the stored object belongs to no session. -/
  | orphan (k : Key) (i : SessId)
  /-- Operator: take a backup of the database. -/
  | snapshot
  /-- Operator: restore the database from a backup. -/
  | restore (index : Nat)

/-- Why a step is refused. -/
inductive Refusal where
  /-- The session row refused the transition. -/
  | row (why : Hub.Upload.Refusal)
  /-- The final key's guard refused the step. -/
  | guard (why : Effect.Refusal)
  /-- The staging lifecycle refused the step. -/
  | stage (why : Lifecycle.Refusal)
  /-- The session already has a row. -/
  | sessionExists
  /-- The session has no row. -/
  | noSession
  /-- The admission deadline has passed. -/
  | expired
  /-- No slot is free. -/
  | noSlot
  /-- The other store does not hold what the transition needs. -/
  | evidenceMissing
  /-- The row is committed or aborted. -/
  | terminal
  /-- The book does not say the final key holds the row's bytes. -/
  | guardDisagrees
  /-- The step belongs to the composite, which adds its evidence. -/
  | compositeStep
  /-- The journal has been deleted. -/
  | journalDeleted
  /-- No staging upload is recorded as created. -/
  | nothingToRemove
  /-- The Complete request is not frozen in the database. -/
  | notFrozen
  /-- Neither the row nor the book says the session is winding down. -/
  | notWinding
  /-- The book is not closed. -/
  | bookOpen
  /-- The journal is already settled. -/
  | alreadySettled
  /-- The journal is not settled. -/
  | notSettled
  /-- A sweep is outstanding. -/
  | effectPending
  /-- A recorded leak has not been reclaimed. -/
  | leakUnreclaimed
  /-- The book was already opened or closed. -/
  | bookOpened
  /-- The final key is reserved. -/
  | keyReserved
  /-- The final key has an intent pending. -/
  | keyBusy
  /-- The guard begins a promotion only for a presented token. -/
  | needsToken
  /-- The row is not `promoting`. -/
  | notPromoting
  /-- The signature does not verify. -/
  | forged
  /-- The token names another final key. -/
  | wrongKey
  /-- The token's session does not hold the reservation. -/
  | notReserved
  /-- A token was already recorded for the session. -/
  | replayed
  /-- The token has expired on the guard's clock. -/
  | tokenExpired
  /-- A database restore reaches the guard only as the operator's step. -/
  | restoreOnly
  /-- The book does not say stored. -/
  | notStored
  /-- The row is not committed for the stored bytes. -/
  | notCommitted
  /-- The book is closed. -/
  | bookClosed
  /-- The book holds a recorded token: its promotion is pending or stored. -/
  | promotionRecorded
  /-- The session has a live row that is not aborting. -/
  | notAborting
  /-- The database has a row for exactly these bytes. -/
  | sessionKnown
  /-- There is no such backup. -/
  | noSnapshot
  deriving DecidableEq, Repr

/-! ## Guards -/

/-- The cross-store evidence a row transition needs. -/
def evidence (s : State) (k : Key) (i : SessId) (r : Row) : Op → Bool
  | .stageVerified _ _ _ => decide ((s.life k i).verified = some r.declared)
  | .permit _ _ _ => decide (book s k i = .reserved)
  | .commit _ incarnation upload =>
    decide ((book s k i).final = some (r.declared, incarnation, upload))
  | .rollback _ => (book s k i).gaveUp r.declared
  | .abortSettled _ => (book s k i).doneWithout r.declared && (s.settled k i).isSome
  | _ => true

/-- Whether a lifecycle step is taken on its own. The five others are steps
of the composite, which adds evidence from another store, or the shared
clock. -/
def journalStep : Lifecycle.Event → Bool
  | .freeze | .abort | .promoted | .finish | .tick _ => false
  | _ => true

/-- Whether a lifecycle step is the provider's or the network's, not the
journal's or the sweeper's. -/
def isEnv : Lifecycle.Event → Bool
  | .createLand | .createDrop | .partLand _ | .closeLand | .closeDrop | .cleanLand | .cleanDrop
  | .sweepLand | .sweepDrop => true
  | _ => false

/-- Whether a removal has something to remove: the journal begins one only
for a staging upload it recorded as created. -/
def removable (x : Lifecycle.State) : Lifecycle.Event → Bool
  | .cleanBegin _ => decide (x.create = .done)
  | _ => true

/-- Whether a journal may wind down: the row is on the abort side, or the
database has no row for the session, or the guard closed the book. -/
def windEvidence (s : State) (k : Key) (i : SessId) : Bool :=
  s.rowIs k i (·.phase.abortSide) || (s.sql.rows k i).isNone || (book s k i).closed

/-- What the reservation and the book require of a guard step. A promotion
begins only by `promote`. Any other operation begins only while the key is
not reserved. A promotion's caller record is marked terminal only after the
book is closed. A database restore is the operator's step. -/
def guardPre (su : Setup) (s : State) (k : Key) : Effect.Event → List (Bool × Refusal)
  | .begin id _ => [(decide (id % 2 = 1), .needsToken), (decide (s.owner k = none), .keyReserved)]
  | .finish id =>
    [(decide (id % 2 = 1) || (s.closed k (id / 2)).isSome ||
        (su.rules.finishOnRow && s.rowIs k (id / 2) (·.phase.terminal)), .bookOpen)]
  | .restoreSql _ => [(false, .restoreOnly)]
  | _ => []

/-- The conditions of a release. -/
def releasePre (su : Setup) (s : State) (k : Key) (i : SessId) : List (Bool × Refusal) :=
  if su.rules.releaseOnRow then
    [(s.rowIs k i (·.phase.abortSide), .notAborting),
     (decide ((s.guard k).pending.map (·.id) ≠ some (promoteOp i)), .promotionRecorded)]
  else
    [(!(book s k i).closed, .bookClosed),
     (decide ((book s k i).named = none), .promotionRecorded),
     (((s.sql.rows k i).isNone && (book s k i).holds) || s.rowIs k i (·.phase.aborting),
       .notAborting)]

/-- The conditions checked before the component's own, with the reason each
one fails, in the order they are reported. -/
def pre (su : Setup) (s : State) : Event → List (Bool × Refusal)
  | .admit k i _ _ now =>
    [((s.sql.rows k i).isNone, .sessionExists), (decide (now < su.expiry k i), .expired),
     (decide (0 < s.sql.free), .noSlot)]
  | .sql k i _ => [((s.sql.rows k i).isSome, .noSession)]
  | .adopt k i incarnation upload =>
    [(s.rowIs k i (fun r => !r.phase.terminal), .terminal),
     (s.rowIs k i (fun r => decide ((book s k i).final = some (r.declared, incarnation, upload))),
       .guardDisagrees)]
  | .stage k i e =>
    [(journalStep e, .compositeStep), (!s.deleted k i || isEnv e, .journalDeleted),
     (removable (s.life k i) e, .nothingToRemove)]
  | .freezeJ k i => [(!s.deleted k i, .journalDeleted), (s.rowIs k i (·.frozen), .notFrozen)]
  | .promotedJ k i =>
    [(!s.deleted k i, .journalDeleted), ((book s k i).final.isSome, .evidenceMissing)]
  | .wind k i => [(!s.deleted k i, .journalDeleted), (windEvidence s k i, .notWinding)]
  | .markSettled k i =>
    [(!s.deleted k i, .journalDeleted), ((s.settled k i).isNone, .alreadySettled),
     ((book s k i).closed, .bookOpen)]
  | .deleteJournal k i =>
    [(!s.deleted k i, .journalDeleted), ((s.settled k i).isSome, .notSettled),
     (decide ((s.life k i).sweep ≠ .pending), .effectPending),
     ((s.life k i).leak.isNone, .leakUnreclaimed)]
  | .tick _ => []
  | .reserve k i =>
    [((s.sql.rows k i).isSome, .noSession), (decide (book s k i = .unopened), .bookOpened),
     (decide (s.owner k = none), .keyReserved), ((s.guard k).pending.isNone, .keyBusy)]
  | .promote k tok =>
    [(decide (tok ∈ s.issued) || !su.unforgeable, .forged), (decide (tok.key = k), .wrongKey),
     (decide (s.owner k = some tok.session), .notReserved),
     ((s.recorded k tok.session).isNone, .replayed),
     (decide ((s.guard k).now < tok.expires), .tokenExpired)]
  | .reissue k i _ => [(s.rowIs k i (fun r => decide (r.phase = .promoting)), .notPromoting)]
  | .guard k e => guardPre su s k e
  | .ack k i =>
    [((book s k i).isStored, .notStored),
     (s.rowIs k i (fun r =>
        decide (r.phase = .committed) && decide ((book s k i).named = some r.declared)),
       .notCommitted)]
  | .release k i => releasePre su s k i
  | .orphan k i =>
    [((book s k i).final.isSome && !((s.closed k i).map Closure.isOrphan).getD false,
       .notStored),
     ((s.sql.rows k i).isNone ||
        s.rowIs k i (fun r => decide ((book s k i).named ≠ some r.declared)), .sessionKnown)]
  | .snapshot => []
  | .restore index => [(s.snaps[index]?.isSome, .noSnapshot)]

/-- The component's own guard: the row machine's for a row transition, the
lifecycle's for a staging step, and `Hub.Effect`'s for a guard step. -/
def Inner (su : Setup) (s : State) : Event → Prop
  | .sql k i op => ∀ r, s.sql.rows k i = some r → r.Can su.cfg.tm op
  | .stage k i e => Lifecycle.Allowed (su.stage k i) (s.life k i) e
  | .freezeJ k i => Lifecycle.Allowed (su.stage k i) (s.life k i) .freeze
  | .promotedJ k i => Lifecycle.Allowed (su.stage k i) (s.life k i) .promoted
  | .wind k i => Lifecycle.Allowed (su.stage k i) (s.life k i) .abort
  | .markSettled k i => Lifecycle.Allowed (su.stage k i) (s.life k i) .finish
  | .promote k tok =>
    Effect.Allowed su.cfg.guard (s.guard k) (.begin (promoteOp tok.session) (.put tok.body))
  | .guard k e => Effect.Allowed su.cfg.guard (s.guard k) e
  | _ => True

/-- The conditions checked after the component's own. -/
def post (s : State) : Event → List (Bool × Refusal)
  | .sql k i op => [(s.rowIs k i (fun r => evidence s k i r op), .evidenceMissing)]
  | _ => []

/-- The guard of each step. -/
def Allowed (su : Setup) (s : State) (e : Event) : Prop :=
  (∀ c ∈ pre su s e, c.1 = true) ∧ Inner su s e ∧ ∀ c ∈ post s e, c.1 = true

/-! ## Effects -/

/-- A row committed on the book's record. The permission deadline is moot
and is kept, or set to zero if a restore removed it. -/
def adopted (r : Row) (incarnation upload : Nat) : Row :=
  { r with
    phase := .committed, final := some (incarnation, upload), quota := .committed, slot := false,
    promoteBy := some (r.promoteBy.getD 0), version := r.version + 1 }

/-- The slots a row change returns to the pool. -/
def returned (before after : Row) : Nat :=
  if before.slot && !after.slot then 1 else 0

/-- The tables with one row replaced and the slot it gave up returned. -/
def Tables.put (t : Tables) (k : Key) (i : SessId) (before after : Row) : Tables :=
  { t with rows := set2 t.rows k i (some after), free := t.free + returned before after }

/-- The tokens after a row transition: `permit` signs one for the row's next
version and admitted bytes. -/
def signedBy (su : Setup) (k : Key) (i : SessId) (r : Row) (issued : List Token) : Op → List Token
  | .permit _ _ now =>
    ⟨i, r.version + 1, k, r.declared, now + su.cfg.tm.permitLifetime⟩ :: issued
  | _ => issued

/-- The state after one session's lifecycle takes a step. -/
def State.stageStep (su : Setup) (s : State) (k : Key) (i : SessId) (e : Lifecycle.Event) :
    State :=
  { s with life := set2 s.life k i (Lifecycle.apply (su.stage k i) (s.life k i) e) }

/-- The state after a step. -/
def apply (su : Setup) (s : State) : Event → State
  | .admit k i declared pins _ =>
    { s with
      sql :=
        { rows := set2 s.sql.rows k i (some (Row.admit declared pins (su.expiry k i)))
          free := s.sql.free - 1
          ids := (k, i) :: s.sql.ids } }
  | .sql k i op =>
    match s.sql.rows k i with
    | some r =>
      { s with
        sql := s.sql.put k i r (r.after su.cfg.tm op)
        issued := signedBy su k i r s.issued op }
    | none => s
  | .adopt k i incarnation upload =>
    match s.sql.rows k i with
    | some r => { s with sql := s.sql.put k i r (adopted r incarnation upload) }
    | none => s
  | .stage k i e => s.stageStep su k i e
  | .freezeJ k i => s.stageStep su k i .freeze
  | .promotedJ k i => s.stageStep su k i .promoted
  | .wind k i => s.stageStep su k i .abort
  | .markSettled k i =>
    { s.stageStep su k i .finish with
      settled := set2 s.settled k i (some (book s k i).final.isSome) }
  | .deleteJournal k i => { s with deleted := set2 s.deleted k i true }
  | .tick elapsed =>
    { s with life := fun k i => Lifecycle.apply (su.stage k i) (s.life k i) (.tick elapsed) }
  | .reserve k i => { s with owner := set1 s.owner k (some i) }
  | .promote k tok =>
    { s with
      guard :=
        set1 s.guard k
          (Effect.apply (s.guard k) (.begin (promoteOp tok.session) (.put tok.body)))
      recorded := set2 s.recorded k tok.session (some tok) }
  | .reissue k i now =>
    match s.sql.rows k i with
    | some r =>
      { s with
        issued := ⟨i, r.version, k, r.declared, now + su.cfg.tm.permitLifetime⟩ :: s.issued }
    | none => s
  | .guard k e => { s with guard := set1 s.guard k (Effect.apply (s.guard k) e) }
  | .ack k i =>
    match book s k i with
    | .stored body incarnation upload => s.closeBook k i (.acked body incarnation upload)
    | _ => s
  | .release k i => s.closeBook k i .aborted
  | .orphan k i =>
    match (book s k i).final with
    | some (body, incarnation, upload) => s.closeBook k i (.orphan body incarnation upload)
    | none => s
  | .snapshot => { s with snaps := s.snaps ++ [⟨s.sql, fun k => (s.guard k).done⟩] }
  | .restore index =>
    match s.snaps[index]? with
    | some x =>
      { s with
        sql := x.tables
        guard := fun k => Effect.apply (s.guard k) (.restoreSql (x.done k)) }
    | none => s

/-- One step of the protocol. -/
def Step (su : Setup) (s t : State) : Prop :=
  ∃ e, Allowed su s e ∧ t = apply su s e

/-! ## The executable check -/

/-- A component's verdict as the composite's. -/
def lift {ε : Type} (wrap : ε → Refusal) : Except ε Unit → Except Refusal Unit
  | .ok () => .ok ()
  | .error why => .error (wrap why)

/-- A lifted verdict accepts exactly when the component's does. -/
theorem lift_ok {ε : Type} (wrap : ε → Refusal) (x : Except ε Unit) :
    lift wrap x = .ok () ↔ x = .ok () := by
  cases x with
  | error why => simp [lift]
  | ok u => cases u; simp [lift]

/-- Decides `Inner`, with the component's reason for a refusal. -/
def inner (su : Setup) (s : State) : Event → Except Refusal Unit
  | .sql k i op =>
    match s.sql.rows k i with
    | some r => lift .row (r.check su.cfg.tm op)
    | none => .ok ()
  | .stage k i e => lift .stage (Lifecycle.check (su.stage k i) (s.life k i) e)
  | .freezeJ k i => lift .stage (Lifecycle.check (su.stage k i) (s.life k i) .freeze)
  | .promotedJ k i => lift .stage (Lifecycle.check (su.stage k i) (s.life k i) .promoted)
  | .wind k i => lift .stage (Lifecycle.check (su.stage k i) (s.life k i) .abort)
  | .markSettled k i => lift .stage (Lifecycle.check (su.stage k i) (s.life k i) .finish)
  | .promote k tok =>
    lift .guard
      (Effect.check su.cfg.guard (s.guard k) (.begin (promoteOp tok.session) (.put tok.body)))
  | .guard k e => lift .guard (Effect.check su.cfg.guard (s.guard k) e)
  | _ => .ok ()

/-- The component checks accept exactly the component guards. -/
theorem inner_iff (su : Setup) (s : State) (e : Event) : inner su s e = .ok () ↔ Inner su s e := by
  cases e with
  | sql k i op =>
    simp only [inner, Inner]
    cases s.sql.rows k i with
    | none => simp
    | some r => simp [lift_ok, Row.check_iff]
  | stage k i e => simp only [inner, Inner, lift_ok, Lifecycle.check_iff]
  | freezeJ k i => simp only [inner, Inner, lift_ok, Lifecycle.check_iff]
  | promotedJ k i => simp only [inner, Inner, lift_ok, Lifecycle.check_iff]
  | wind k i => simp only [inner, Inner, lift_ok, Lifecycle.check_iff]
  | markSettled k i => simp only [inner, Inner, lift_ok, Lifecycle.check_iff]
  | promote k tok => simp only [inner, Inner, lift_ok, Effect.check_iff]
  | guard k e => simp only [inner, Inner, lift_ok, Effect.check_iff]
  | _ => simp [inner, Inner]

/-- Decides `Allowed`, with the reason for a refusal: the conditions before
the component's, the component's own, then the evidence. -/
def check (su : Setup) (s : State) (e : Event) : Except Refusal Unit :=
  match firstFailure (pre su s e) with
  | .error why => .error why
  | .ok () =>
    match inner su s e with
    | .error why => .error why
    | .ok () => firstFailure (post s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff (su : Setup) (s : State) (e : Event) :
    check su s e = .ok () ↔ Allowed su s e := by
  have before := firstFailure_ok (pre su s e)
  have own := inner_iff su s e
  have after := firstFailure_ok (post s e)
  unfold check Allowed
  cases first : firstFailure (pre su s e) with
  | error why =>
    rw [first] at before
    simp only [reduceCtorEq, false_iff] at before
    exact ⟨fun h => (nomatch h), fun h => absurd h.1 before⟩
  | ok u =>
    cases u
    rw [first] at before
    simp only [true_iff] at before
    cases second : inner su s e with
    | error why =>
      rw [second] at own
      simp only [reduceCtorEq, false_iff] at own
      exact ⟨fun h => (nomatch h), fun h => absurd h.2.1 own⟩
    | ok u =>
      cases u
      rw [second] at own
      simp only [true_iff] at own
      simp only [after]
      exact ⟨fun h => ⟨before, own, h⟩, fun h => h.2.2⟩

/-- Runs steps in order. A refused step changes nothing and the run
continues, so the result has a verdict for every step. -/
def run (su : Setup) (s : State) : List Event → List (Option Refusal) × State
  | [] => ([], s)
  | e :: rest =>
    match check su s e with
    | .ok () =>
      let out := run su (apply su s e) rest
      (none :: out.1, out.2)
    | .error why =>
      let out := run su s rest
      (some why :: out.1, out.2)

/-- A replay takes only steps of the protocol: its final state is reachable
from its first. -/
theorem run_reaches (su : Setup) (s : State) (events : List Event) :
    Star (Step su) s (run su s events).2 := by
  induction events generalizing s with
  | nil => exact .refl s
  | cons e rest ih =>
    simp only [run]
    cases verdict : check su s e with
    | error why => exact ih s
    | ok u =>
      cases u
      exact .head ⟨e, (check_iff su s e).mp verdict, rfl⟩ (ih _)

/-! ## What backs the cross-store conditions -/

open Hub.Sql in
/-- One declaration per condition that a step of one store reads from
another. -/
def guards : List GuardDecl :=
  [ ⟨"admit", "a slot is free", .compareAndSwap, "the slot pool row, written in the transaction"⟩,
    ⟨"sql stageVerified", "the journal's verification receipt equals the admitted bytes",
      .stableFact, "journal effect verify-stage: never rewritten with other bytes"⟩,
    ⟨"sql permit", "the book says reserved", .stableFact,
      "guard: a reserved book is left only by a recorded token or a release, which the latch excludes"⟩,
    ⟨"sql commit, adopt", "the book says the final key holds the row's bytes", .stableFact,
      "guard receipt, then the closure record: a book never moves backwards"⟩,
    ⟨"sql rollback", "the book shows the promotion will not be performed", .stableFact,
      "guard receipt, then the closure record"⟩,
    ⟨"sql abortSettled", "the book is closed without the row's bytes and the journal is settled",
      .stableFact, "guard closure record; journal settled marker or tombstone"⟩,
    ⟨"freezeJ", "SQL holds the frozen Complete request", .stableFact,
      "the journal's own marker is what later steps read; the row is re-frozen after a restore"⟩,
    ⟨"promotedJ, markSettled", "the book says stored, or is closed", .stableFact,
      "guard receipt, then the closure record"⟩,
    ⟨"wind", "the row is on the abort side, absent, or the book is closed", .stableFact,
      "the marker only stops the upload: a row a restore brings back aborts or adopts"⟩,
    ⟨"reserve", "the session was admitted", .stableFact,
      "a reservation for a forgotten session is released by the book"⟩,
    ⟨"promote", "the signature verifies and names this key", .stableFact,
      "a signature is a function of the token"⟩,
    ⟨"promote", "the session holds the reservation and no token is recorded for it",
      .compareAndSwap, "guard storage: owner and recorded token, written in the same turn"⟩,
    ⟨"guard finish", "the book is closed", .compareAndSwap,
      "guard storage: the closure record"⟩,
    ⟨"ack", "the row is committed for the stored bytes", .stableFact,
      "a row a restore un-commits adopts the same closure"⟩,
    ⟨"release", "no token is recorded or the promotion was refused; the row is aborting or absent",
      .stableFact, "guard storage for the book; a row brought back finds the closed book"⟩,
    ⟨"orphan", "the database has no row for the stored bytes", .stableFact,
      "the closure keeps the bytes; a row brought back adopts it"⟩ ]

/-- Every cross-store condition is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by decide

end Hub.Upload.Whole
