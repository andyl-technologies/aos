import Hub.Upload.Session

/-!
# A database restore, seen from one upload

The SQL database can be restored from a backup. The final key's guard, the
journal, and the provider are not part of that backup: after a restore they
are exactly as they were, and the session row is as it was when the backup
was taken, which may be before the session was admitted. This module is the
protocol of one session and its final key with that event in it. It keeps
only what the row and the guard say to each other; staging, quota, and the
guard's provider machinery are in `Hub.Upload.Complete` and `Hub.Effect`.

```text
 row:    (none) -> admitted -> verified -> promoting -> committed
                      |           |            | rollback
                      +-----------+------------+----> aborting -> aborted

 book:   unopened -> reserved -> pending b -> stored b -> closedCommitted b
                        |             |
                        |             +-----> refused
                        +---------------------------+---> closedAborted
```

The *book* is what the guard durably remembers about the session: whether it
holds the reservation, the body of the token it recorded, how the promotion
ended, and how the book was closed. A closed book is kept: it is what
answers a row that a later restore brings back.

## The rule: the guard's record is the truth

A restore can only make the row *older* than the guard. The guard never goes
back. So every question about how a session ended is answered by the book,
and the row is made to follow.

**Commit follows the book.** `commit` is accepted from any live phase, not
only `promoting`, when the book says the final key holds the row's admitted
body (`stored` or `closedCommitted` with that body). Without a restore this
adds nothing: the book says stored only for a `promoting` or `committed`
row. After a restore it is how a row that was committed, and is now
`admitted` again, becomes committed again without touching the provider.

**Abort needs the book's consent.** `release` is refused while the book
holds a recorded token: `pending` must be settled first, and `stored` can
never be released as an abort. `abortSettled` needs the book closed as
aborted. So a restored row cannot abort a session whose bytes the final key
holds (`stored_refuses_abort`), and a restored row cannot commit a session
the guard closed as aborted (`aborted_refuses_commit`).

**Rollback reads the book.** `rollback` is accepted when the book says the
promotion was not performed (`refused`), and also when the book is already
`closedAborted`: the receipt that said so may have been retired long before
the backup that brought the `promoting` row back.

**A forgotten session gives the key back.** If the restore predates the
admission, the row is gone and the guard still holds the reservation.
`release` is accepted for a held book with no recorded token when there is
no row; a `pending` intent is settled first; and a book that says `stored`
for a row that is gone is closed by `orphan`. The object then belongs to no
session the database knows, and it is the store's inventory, not this
protocol, that finds it.

**A session identifier used again.** After such a restore the client may
admit the same identifier for different bytes. The book of the earlier use
is still there. A row whose admitted body differs from the body the book
recorded can never commit; it is rolled back and aborted on the evidence
that the book speaks of other bytes (`Book.gaveUp`, `Book.doneWithout`), and
a `stored` book is closed by `orphan`. No exit is lost and the final key is
never claimed for bytes the row did not admit.

**The journal follows the guard.** The settled marker is written from the
closed book, so it cannot disagree with the guard, whatever the row says
after a restore.

## What an implementation must do after a restore

Run the reconciler over every session the guard has a book for and every
live row. `Hub.Upload.RestoreReconcile` gives its program, one step chosen
from the row and the book alone, and proves that repeating it ends at rest:
the reservation released, and the row absent, committed, or aborted in
agreement with the book.

## Retention

A closed book may be deleted only when no backup that could still be
restored contains a non-terminal row for the session. The model never
deletes a book; the bound is the backup retention period, which is the
operator's to state.

## What backs each guard

Every step is one write to one store. Each condition that reads the other
store is evidence that stays true: the book never moves backwards, and a
condition on the row is re-checked by the row's own compare-and-swap in the
transaction that writes it (`Hub.Upload.RestoreReconcile` lists them).

## The rule this replaces

`Hub.Upload.Complete` releases the reservation on the row's word alone
(the row is on the abort side and no promotion is pending). After a restore
that is unsound; `Hub.Upload.RestoreReconcile` gives the run.

## Theorems

* `check_iff`: the executable check accepts exactly the allowed steps.
* `run_reaches`: a replay takes only steps of the protocol.
* `restore_keeps_guard`: a restore changes the row and nothing else.
* `Inv.init`, `Inv.step`, `Inv.reach`: the invariant holds in every reachable
  state, restores included.
* `committed_agrees`: a committed row's bytes are at the final key and the book says so.
* `aborted_agrees`: an aborted row's bytes are not what the book recorded for the final key.
* `final_named_by_token`: the final key holds only bytes named by a signed token.
* `journal_follows_guard`: the settled marker says committed exactly when the book does.
* `aborted_refuses_commit`: a row cannot commit against a book that refused or closed as aborted.
* `stored_refuses_abort`: a row cannot release or finish an abort against a book
  that recorded its bytes as stored.
-/

namespace Hub.Upload.Restore

/-! ## State -/

/-- The row's phase, as far as the guard is concerned. `admitted` covers a
frozen row; `aborting` covers `abort_pending` and `abort_unknown`. -/
inductive Phase where
  /-- Admitted. -/
  | admitted
  /-- The staged object was verified. -/
  | verified
  /-- A permission is out. -/
  | promoting
  /-- Committed. Terminal. -/
  | committed
  /-- An abort is in progress. -/
  | aborting
  /-- Aborted. Terminal. -/
  | aborted
  deriving DecidableEq, Repr

/-- Whether the phase is terminal. -/
def Phase.terminal : Phase → Bool
  | .committed | .aborted => true
  | _ => false

/-- The session row. -/
structure Row where
  /-- The phase. -/
  phase : Phase
  /-- The admitted digest. -/
  body : Nat
  deriving DecidableEq, Repr

/-- What the final key's guard durably remembers about the session. -/
inductive Book where
  /-- The session never reserved the key. -/
  | unopened
  /-- The session holds the reservation; no token is recorded. -/
  | reserved
  /-- A token for this body is recorded and its intent is pending. -/
  | pending (body : Nat)
  /-- The promotion took effect: the final key holds this body. The session
  still holds the reservation. -/
  | stored (body : Nat)
  /-- The promotion did not take effect and never will. The session still
  holds the reservation. -/
  | refused
  /-- Closed after the commit was acknowledged, or as an orphan. -/
  | closedCommitted (body : Nat)
  /-- Closed on the abort side. -/
  | closedAborted
  deriving DecidableEq, Repr

/-- Whether the session holds the final key's reservation. -/
def Book.holds : Book → Bool
  | .reserved | .pending _ | .stored _ | .refused => true
  | _ => false

/-- Whether the book is closed. -/
def Book.closed : Book → Bool
  | .closedCommitted _ | .closedAborted => true
  | _ => false

/-- The body the guard recorded as held by the final key. -/
def Book.final : Book → Option Nat
  | .stored body | .closedCommitted body => some body
  | _ => none

/-- The body of the token the guard recorded. -/
def Book.named : Book → Option Nat
  | .pending body | .stored body | .closedCommitted body => some body
  | _ => none

/-- Whether a recorded token's intent is pending. -/
def Book.isPending : Book → Bool
  | .pending _ => true
  | _ => false

/-- Whether the book says the promotion took effect and the session still
holds the reservation. -/
def Book.isStored : Book → Bool
  | .stored _ => true
  | _ => false

/-- Whether the book shows that a promotion of `body` will never be
performed: it was refused, the book is closed as aborted, or the book
recorded other bytes. -/
def Book.gaveUp (book : Book) (body : Nat) : Bool :=
  match book with
  | .refused | .closedAborted => true
  | .stored other | .closedCommitted other => other != body
  | _ => false

/-- Whether the book is closed without `body` at the final key. -/
def Book.doneWithout (book : Book) (body : Nat) : Bool :=
  match book with
  | .closedAborted => true
  | .closedCommitted other => other != body
  | _ => false

/-- One session, its final key, and the backups. -/
structure State where
  /-- SQL: the session row. -/
  row : Option Row
  /-- Guard: the session's book. -/
  book : Book
  /-- Provider: the bytes the final key holds on this session's account. -/
  object : Option Nat
  /-- Network: the bodies of the tokens signed so far. -/
  tokens : List Nat
  /-- Journal: the settled marker, `true` for committed. -/
  settled : Option Bool
  /-- Operator: the row as each backup has it. -/
  snapshots : List (Option Row)
  deriving DecidableEq, Repr

/-- Nothing admitted, nothing reserved, no backups. -/
def State.init : State :=
  { row := none, book := .unopened, object := none, tokens := [], settled := none,
    snapshots := [] }

/-- Whether the row exists and satisfies a predicate. -/
def State.rowIs (s : State) (f : Row → Bool) : Bool :=
  match s.row with
  | some r => f r
  | none => false

/-! ## Events -/

/-- One step of one actor. -/
inductive Event where
  /-- SQL: admit the session for this body. -/
  | admit (body : Nat)
  /-- SQL: record the staged object as verified. -/
  | verify
  /-- Guard: reserve the final key. -/
  | reserve
  /-- SQL: enter `promoting` and sign the token. -/
  | permit
  /-- Guard: accept a token for this body, record it, begin the intent. -/
  | promote (body : Nat)
  /-- Guard: the promotion took effect and is recorded. -/
  | land
  /-- Guard: the promotion is settled as not performed. -/
  | fail
  /-- SQL: commit on the book's record. -/
  | commit
  /-- Guard: the commit is acknowledged; close the book. -/
  | ack
  /-- SQL: a client abort or the reaper's claim. -/
  | abort
  /-- SQL: give up a promotion the book shows will never be performed. -/
  | rollback
  /-- Guard: release the reservation on the abort side, or for a session the
  database has no row for. -/
  | release
  /-- Guard: close a book that says stored for a session the database has no
  row for, or has a row for other bytes. -/
  | orphan
  /-- SQL: finish the abort. -/
  | abortSettled
  /-- Journal: retain the settled marker. -/
  | markSettled
  /-- Operator: take a backup of the database. -/
  | snapshot
  /-- Operator: restore the database from a backup. -/
  | restore (index : Nat)
  deriving DecidableEq, Repr

/-- Why a step is refused. -/
inductive Refusal where
  /-- The session already has a row. -/
  | sessionExists
  /-- The session has no row. -/
  | noSession
  /-- The transition does not apply in the row's phase. -/
  | wrongPhase
  /-- The row is committed or aborted. -/
  | terminal
  /-- The book was already opened. -/
  | bookOpened
  /-- The session does not hold the reservation with no token recorded. -/
  | notReserved
  /-- No token for this body was signed. -/
  | forged
  /-- No intent is pending. -/
  | noIntent
  /-- The book does not say what the transition needs. -/
  | guardDisagrees
  /-- The book does not say stored. -/
  | notStored
  /-- The row is not committed for the stored body. -/
  | notCommitted
  /-- The book is closed. -/
  | bookClosed
  /-- The book holds a recorded token: its promotion is pending or stored. -/
  | promotionRecorded
  /-- The session has a live row that is not aborting. -/
  | notAborting
  /-- The database has a row for exactly these bytes. -/
  | sessionKnown
  /-- The journal is already settled. -/
  | alreadySettled
  /-- The book is not closed. -/
  | bookOpen
  /-- There is no such backup. -/
  | noSnapshot
  deriving DecidableEq, Repr

/-- The conditions of each step with the reason each one fails, in the order
they are reported. -/
def conditions (s : State) : Event → List (Bool × Refusal)
  | .admit _ => [(s.row.isNone, .sessionExists)]
  | .verify => [(s.rowIs (fun r => decide (r.phase = .admitted)), .wrongPhase)]
  | .reserve => [(s.row.isSome, .noSession), (decide (s.book = .unopened), .bookOpened)]
  | .permit =>
    [(s.rowIs (fun r => decide (r.phase = .verified)), .wrongPhase),
     (decide (s.book = .reserved), .notReserved)]
  | .promote body =>
    [(decide (body ∈ s.tokens), .forged), (decide (s.book = .reserved), .notReserved)]
  | .land => [(s.book.isPending, .noIntent)]
  | .fail => [(s.book.isPending, .noIntent)]
  | .commit =>
    [(s.rowIs (fun r => !r.phase.terminal), .terminal),
     (s.rowIs (fun r => decide (s.book.final = some r.body)), .guardDisagrees)]
  | .ack =>
    [(s.book.isStored, .notStored),
     (s.rowIs (fun r => decide (r.phase = .committed) && decide (s.book.final = some r.body)),
       .notCommitted)]
  | .abort =>
    [(s.rowIs (fun r => decide (r.phase = .admitted) || decide (r.phase = .verified)),
       .wrongPhase)]
  | .rollback =>
    [(s.rowIs (fun r => decide (r.phase = .promoting)), .wrongPhase),
     (s.rowIs (fun r => s.book.gaveUp r.body), .guardDisagrees)]
  | .release =>
    [(!s.book.closed, .bookClosed),
     (decide (s.book.named = none), .promotionRecorded),
     ((s.row.isNone && s.book.holds) || s.rowIs (fun r => decide (r.phase = .aborting)),
       .notAborting)]
  | .orphan =>
    [(s.book.isStored, .notStored),
     (s.row.isNone || s.rowIs (fun r => decide (s.book.final ≠ some r.body)), .sessionKnown)]
  | .abortSettled =>
    [(s.rowIs (fun r => decide (r.phase = .aborting)), .wrongPhase),
     (s.rowIs (fun r => s.book.doneWithout r.body), .guardDisagrees)]
  | .markSettled => [(s.settled.isNone, .alreadySettled), (s.book.closed, .bookOpen)]
  | .snapshot => []
  | .restore index => [(s.snapshots[index]?.isSome, .noSnapshot)]

/-- The guard of each step: every one of its conditions. -/
def Allowed (s : State) (e : Event) : Prop :=
  ∀ c ∈ conditions s e, c.1 = true

/-- Whether a step is allowed is decidable. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  unfold Allowed
  infer_instance

/-- The row with a new phase. -/
def State.move (s : State) (phase : Phase) : State :=
  { s with row := s.row.map fun r => { r with phase } }

/-- The state after a step. -/
def apply (s : State) : Event → State
  | .admit body => { s with row := some ⟨.admitted, body⟩ }
  | .verify => s.move .verified
  | .reserve => { s with book := .reserved }
  | .permit =>
    { s.move .promoting with
      tokens :=
        match s.row with
        | some r => r.body :: s.tokens
        | none => s.tokens }
  | .promote body => { s with book := .pending body }
  | .land =>
    match s.book with
    | .pending body => { s with book := .stored body, object := some body }
    | _ => s
  | .fail => { s with book := .refused }
  | .commit => s.move .committed
  | .ack =>
    match s.book with
    | .stored body => { s with book := .closedCommitted body }
    | _ => s
  | .abort => s.move .aborting
  | .rollback => s.move .aborting
  | .release => { s with book := .closedAborted }
  | .orphan =>
    match s.book with
    | .stored body => { s with book := .closedCommitted body }
    | _ => s
  | .abortSettled => s.move .aborted
  | .markSettled => { s with settled := some s.book.final.isSome }
  | .snapshot => { s with snapshots := s.snapshots ++ [s.row] }
  | .restore index =>
    match s.snapshots[index]? with
    | some row => { s with row }
    | none => s

/-- One step of the protocol. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-- Decides `Allowed`, with the reason for a refusal. -/
def check (s : State) (e : Event) : Except Refusal Unit :=
  firstFailure (conditions s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff (s : State) (e : Event) : check s e = .ok () ↔ Allowed s e :=
  firstFailure_ok _

/-- Runs steps in order. A refused step changes nothing and the run
continues, so the result has a verdict for every step. -/
def run (s : State) : List Event → List (Option Refusal) × State
  | [] => ([], s)
  | e :: rest =>
    match check s e with
    | .ok () =>
      let out := run (apply s e) rest
      (none :: out.1, out.2)
    | .error why =>
      let out := run s rest
      (some why :: out.1, out.2)

/-- A replay takes only steps of the protocol. -/
theorem run_reaches (s : State) (events : List Event) : Star Step s (run s events).2 := by
  induction events generalizing s with
  | nil => exact .refl s
  | cons e rest ih =>
    simp only [run]
    cases verdict : check s e with
    | error why => exact ih s
    | ok u =>
      cases u
      exact .head ⟨e, (check_iff s e).mp verdict, rfl⟩ (ih _)

/-- A restore replaces the row with the backup's and leaves the guard's
book, the final key, the signed tokens, the journal, and the backups exactly
as they were. -/
theorem restore_keeps_guard (s : State) (index : Nat) :
    (apply s (.restore index)).book = s.book ∧ (apply s (.restore index)).object = s.object ∧
      (apply s (.restore index)).tokens = s.tokens ∧
      (apply s (.restore index)).settled = s.settled ∧
      (apply s (.restore index)).snapshots = s.snapshots := by
  simp only [apply]
  split <;> exact ⟨rfl, rfl, rfl, rfl, rfl⟩

/-! ## The invariant -/

/-- What a row, current or in a backup, may say given the book: a
`promoting` row had a reservation and a signed token; a committed row's
bytes are the ones the book recorded at the final key; an aborted row's
book is closed without its bytes. -/
def Ok (book : Book) (tokens : List Nat) : Option Row → Prop
  | none => True
  | some r =>
    (r.phase = .promoting → book ≠ .unopened ∧ r.body ∈ tokens) ∧
      (r.phase = .committed → book.final = some r.body) ∧
      (r.phase = .aborted → book.doneWithout r.body = true)

/-- A row that agrees with a book agrees with any later book: one that
keeps what was recorded at the final key, stays closed the same way, and
stays opened, with at least the same tokens. -/
theorem Ok.mono {book later : Book} {tokens more : List Nat} {row : Option Row}
    (ok : Ok book tokens row) (final : ∀ body, book.final = some body → later.final = some body)
    (done : ∀ body, book.doneWithout body = true → later.doneWithout body = true)
    (opened : book ≠ .unopened → later ≠ .unopened) (kept : ∀ body ∈ tokens, body ∈ more) :
    Ok later more row := by
  cases row with
  | none => trivial
  | some r =>
    obtain ⟨promoting, committed, aborted⟩ := ok
    exact ⟨fun h => ⟨opened (promoting h).1, kept _ (promoting h).2⟩,
      fun h => final _ (committed h), fun h => done _ (aborted h)⟩

/-- What holds in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- The row agrees with the book. -/
  row : Ok s.book s.tokens s.row
  /-- Every backup's row agrees with the book as it is now. -/
  snaps : ∀ x ∈ s.snapshots, Ok s.book s.tokens x
  /-- The final key holds exactly what the book recorded. -/
  object : s.object = s.book.final
  /-- The body the book recorded is the body of a signed token. -/
  token : ∀ body, s.book.named = some body → body ∈ s.tokens
  /-- A settled journal belongs to a closed book and says committed exactly
  when the book does. -/
  journal : ∀ c, s.settled = some c → s.book.closed = true ∧ c = s.book.final.isSome

/-- The empty state satisfies the invariant. -/
theorem Inv.init : Inv State.init where
  row := trivial
  snaps := fun _ member => nomatch member
  object := rfl
  token := fun _ named => nomatch named
  journal := fun _ settled => nomatch settled

/-- Replacing the row by one that agrees with the book keeps the
invariant. -/
theorem Inv.setRow {s : State} (inv : Inv s) (row : Option Row) (ok : Ok s.book s.tokens row) :
    Inv { s with row } :=
  ⟨ok, inv.snaps, inv.object, inv.token, inv.journal⟩

/-- Moving an open book forward keeps the invariant, given that the new
book keeps what was recorded, stays opened, names a signed token, and the
final key holds what it records. -/
theorem Inv.setBook {s : State} (inv : Inv s) (later : Book) (object : Option Nat)
    («open» : s.book.closed = false)
    (final : ∀ body, s.book.final = some body → later.final = some body)
    (opened : s.book ≠ .unopened → later ≠ .unopened)
    (named : ∀ body, later.named = some body → body ∈ s.tokens)
    (holds : object = later.final) : Inv { s with book := later, object } := by
  have done : ∀ body, s.book.doneWithout body = true → later.doneWithout body = true := by
    intro body was
    cases book : s.book <;> simp_all [Book.doneWithout, Book.closed]
  refine ⟨inv.row.mono final done opened fun _ h => h,
    fun x member => (inv.snaps x member).mono final done opened fun _ h => h, holds, named, ?_⟩
  intro c settled
  have closed := (inv.journal c settled).1
  rw [«open»] at closed
  cases closed

/-- Every step keeps the invariant, a restore included: the backup's row
agrees with the book as it is now, because the book only moved forward. -/
theorem Inv.step {s : State} (inv : Inv s) {e : Event} (allowed : Allowed s e) :
    Inv (apply s e) := by
  cases e with
  | admit body => exact inv.setRow _ ⟨(fun h => nomatch h), (fun h => nomatch h), (fun h => nomatch h)⟩
  | verify =>
    refine inv.setRow _ ?_
    cases s.row with
    | none => trivial
    | some r => exact ⟨(fun h => nomatch h), (fun h => nomatch h), (fun h => nomatch h)⟩
  | reserve =>
    simp [Allowed, conditions] at allowed
    refine inv.setBook .reserved s.object (by simp [allowed.2, Book.closed]) ?_ ?_ ?_ ?_
    · simp [allowed.2, Book.final]
    · exact (fun _ h => nomatch h)
    · exact (fun _ h => nomatch h)
    · rw [inv.object, allowed.2]
      rfl
  | permit =>
    simp [Allowed, conditions, State.rowIs] at allowed
    obtain ⟨phase, reserved⟩ := allowed
    cases row : s.row with
    | none => simp [row] at phase
    | some r =>
      have wider : ∀ body ∈ s.tokens, body ∈ r.body :: s.tokens :=
        fun _ h => List.mem_cons_of_mem _ h
      have after : apply s .permit =
          { s with row := some ⟨.promoting, r.body⟩, tokens := r.body :: s.tokens } := by
        simp [apply, State.move, row]
      rw [after]
      refine ⟨?_, ?_, inv.object, fun body named => wider _ (inv.token body named), inv.journal⟩
      · exact ⟨fun _ => ⟨by simp [reserved], List.mem_cons_self ..⟩, (fun h => nomatch h),
          (fun h => nomatch h)⟩
      · intro x member
        exact (inv.snaps x member).mono (fun _ h => h) (fun _ h => h) (fun h => h) wider
  | promote body =>
    simp [Allowed, conditions] at allowed
    refine inv.setBook (.pending body) s.object (by simp [allowed.2, Book.closed]) ?_ ?_ ?_ ?_
    · simp [allowed.2, Book.final]
    · exact (fun _ h => nomatch h)
    · intro other named
      have same : body = other := by simpa [Book.named] using named
      exact same ▸ allowed.1
    · rw [inv.object, allowed.2]
      rfl
  | land =>
    simp [Allowed, conditions] at allowed
    cases book : s.book <;> simp [book, Book.isPending] at allowed
    rename_i body
    simp only [apply, book]
    have token := inv.token body (by simp [book, Book.named])
    have moved := inv.setBook (.stored body) (some body) (by simp [book, Book.closed])
      (by simp [book, Book.final]) (fun _ h => nomatch h)
      (by intro other named; have same : body = other := by simpa [Book.named] using named
          exact same ▸ token) rfl
    exact moved
  | fail =>
    simp [Allowed, conditions] at allowed
    cases book : s.book <;> simp [book, Book.isPending] at allowed
    refine inv.setBook .refused s.object (by simp [book, Book.closed]) ?_ ?_ ?_ ?_
    · simp [book, Book.final]
    · exact (fun _ h => nomatch h)
    · exact (fun _ h => nomatch h)
    · rw [inv.object, book]
      rfl
  | commit =>
    simp [Allowed, conditions, State.rowIs] at allowed
    refine inv.setRow _ ?_
    cases row : s.row with
    | none => trivial
    | some r =>
      simp only [row] at allowed
      exact ⟨(fun h => nomatch h), fun _ => of_decide_eq_true allowed.2, (fun h => nomatch h)⟩
  | ack =>
    simp [Allowed, conditions] at allowed
    cases book : s.book <;> simp [book, Book.isStored] at allowed
    rename_i body
    simp only [apply, book]
    have token := inv.token body (by simp [book, Book.named])
    have object : s.object = some body := by simp [inv.object, book, Book.final]
    have moved := inv.setBook (.closedCommitted body) s.object (by simp [book, Book.closed])
      (by simp [book, Book.final]) (fun _ h => nomatch h)
      (by intro other named; have same : body = other := by simpa [Book.named] using named
          exact same ▸ token) (by simp [object, Book.final])
    exact moved
  | abort =>
    refine inv.setRow _ ?_
    cases s.row with
    | none => trivial
    | some r => exact ⟨(fun h => nomatch h), (fun h => nomatch h), (fun h => nomatch h)⟩
  | rollback =>
    refine inv.setRow _ ?_
    cases s.row with
    | none => trivial
    | some r => exact ⟨(fun h => nomatch h), (fun h => nomatch h), (fun h => nomatch h)⟩
  | release =>
    simp [Allowed, conditions] at allowed
    obtain ⟨«open», unnamed, _⟩ := allowed
    refine inv.setBook .closedAborted s.object «open» ?_ ?_ ?_ ?_
    · intro body final
      cases book : s.book <;> simp_all [Book.final, Book.named]
    · exact (fun _ h => nomatch h)
    · exact (fun _ h => nomatch h)
    · rw [inv.object]
      cases book : s.book <;> simp_all [Book.final, Book.named]
  | orphan =>
    simp [Allowed, conditions] at allowed
    cases book : s.book <;> simp [book, Book.isStored] at allowed
    rename_i body
    simp only [apply, book]
    have token := inv.token body (by simp [book, Book.named])
    have object : s.object = some body := by simp [inv.object, book, Book.final]
    have moved := inv.setBook (.closedCommitted body) s.object (by simp [book, Book.closed])
      (by simp [book, Book.final]) (fun _ h => nomatch h)
      (by intro other named; have same : body = other := by simpa [Book.named] using named
          exact same ▸ token) (by simp [object, Book.final])
    exact moved
  | abortSettled =>
    simp [Allowed, conditions, State.rowIs] at allowed
    refine inv.setRow _ ?_
    cases row : s.row with
    | none => trivial
    | some r =>
      simp only [row] at allowed
      exact ⟨(fun h => nomatch h), (fun h => nomatch h), fun _ => allowed.2⟩
  | markSettled =>
    simp [Allowed, conditions] at allowed
    refine ⟨inv.row, inv.snaps, inv.object, inv.token, ?_⟩
    intro c settled
    cases settled
    exact ⟨allowed.2, rfl⟩
  | snapshot =>
    refine ⟨inv.row, ?_, inv.object, inv.token, inv.journal⟩
    intro x member
    rcases List.mem_append.mp member with old | new
    · exact inv.snaps x old
    · have same : x = s.row := by simpa using new
      exact same ▸ inv.row
  | restore index =>
    simp only [apply]
    cases found : s.snapshots[index]? with
    | none => exact inv
    | some row => exact inv.setRow row (inv.snaps row (List.mem_of_getElem? found))

/-- The invariant holds in every reachable state. -/
theorem Inv.reach {s : State} (run : Star Step .init s) : Inv s := by
  refine Star.invariant (inv := Inv) ?_ run Inv.init
  rintro a b inv ⟨e, allowed, rfl⟩
  exact inv.step allowed

/-! ## The row cannot contradict the guard -/

variable {s : State}

/-- A committed row's bytes are at the final key, and the book says so,
however many restores happened. -/
theorem committed_agrees (inv : Inv s) {r : Row} (row : s.row = some r)
    (committed : r.phase = .committed) :
    s.book.final = some r.body ∧ s.object = some r.body := by
  have ok := inv.row
  rw [row] at ok
  exact ⟨ok.2.1 committed, inv.object ▸ ok.2.1 committed⟩

/-- An aborted row's book is closed, and neither the book nor the final key
holds the row's bytes on this session's account. -/
theorem aborted_agrees (inv : Inv s) {r : Row} (row : s.row = some r)
    (aborted : r.phase = .aborted) :
    s.book.closed = true ∧ s.book.final ≠ some r.body ∧ s.object ≠ some r.body := by
  have ok := inv.row
  rw [row] at ok
  have done := ok.2.2 aborted
  have facts : s.book.closed = true ∧ s.book.final ≠ some r.body := by
    cases book : s.book <;> simp_all [Book.doneWithout, Book.closed, Book.final]
  exact ⟨facts.1, facts.2, inv.object ▸ facts.2⟩

/-- The final key holds only bytes that a signed token names. -/
theorem final_named_by_token (inv : Inv s) {body : Nat} (held : s.object = some body) :
    body ∈ s.tokens := by
  refine inv.token body ?_
  have final := inv.object ▸ held
  cases book : s.book <;> simp_all [Book.final, Book.named]

/-- The journal's settled marker says committed exactly when the guard's
closed book does. It is written from the book, so a restore cannot make it
disagree. -/
theorem journal_follows_guard (inv : Inv s) {c : Bool} (settled : s.settled = some c) :
    s.book.closed = true ∧ (c = true ↔ ∃ body, s.book = .closedCommitted body) := by
  obtain ⟨closed, same⟩ := inv.journal c settled
  refine ⟨closed, ?_⟩
  subst same
  cases book : s.book <;> simp_all [Book.final, Book.closed]

/-- A row cannot commit against a book that refused the promotion or closed
as aborted, whatever phase a restore left the row in. -/
theorem aborted_refuses_commit (settled : s.book = .refused ∨ s.book = .closedAborted) :
    ¬Allowed s .commit := by
  intro allowed
  simp [Allowed, conditions, State.rowIs] at allowed
  cases row : s.row with
  | none => simp [row] at allowed
  | some r => rcases settled with book | book <;> simp [row, book, Book.final] at allowed

/-- A row cannot abort against a book that recorded its bytes at the final
key: the reservation is not released, and the abort is not finished. -/
theorem stored_refuses_abort {r : Row} (row : s.row = some r)
    (stored : s.book.final = some r.body) :
    ¬Allowed s .release ∧ ¬Allowed s .abortSettled ∧ ¬Allowed s .rollback := by
  refine ⟨?_, ?_, ?_⟩ <;> intro allowed <;>
    simp [Allowed, conditions, State.rowIs, row] at allowed <;>
    cases book : s.book <;>
    simp_all [Book.final, Book.named, Book.closed, Book.doneWithout, Book.gaveUp]

end Hub.Upload.Restore
