import Hub.Iam.Replay
import Hub.Sql.Guard

/-!
# Restoring identity state

A database backup holds identity rows as they were when it was taken. After
the backup, credentials are revoked, principals are deleted, and roles are
withdrawn. Restoring the backup brings all of them back. This module
specifies what makes a restored database unable to act on authority that was
withdrawn after its backup.

It is the identity side of `Hub.Lifecycle.Restore`, which specifies restore
for the whole deployment. The two agree on the rule and on its names: a
revocation log outside the database whose length is the *revocation epoch*, a
count of applied entries inside the database, acceptance only when the two
are equal, and transient authentication state restored empty. This module
does not import that one; it refines its `credentials`, `applied`,
`sessions`, and `revocations` with what identity needs (who owns a
credential, and that deleting a principal and withdrawing a role are
revocations too).

## The protocol

**Everything revocable has an identifier that is never reused.** A principal
incarnation, a credential, and a membership grant each get an identifier from
a counter that lives outside the database (or, equivalently, a random
identifier). A restore must not rewind it: a rewound counter would hand a
revoked identifier to a new row.

**Revocations are logged outside the database.** The *authority* is durable
state a database restore does not touch. It keeps the log of retired
identifiers, append-only. The log's length is the revocation epoch, and it
only grows (`epoch_monotone`).

**The database counts what it has applied.** `retire` appends the identifier
to the log (a conditional write on the log's length) and removes the row,
and every row that depends on it, from the database, advancing `applied`. If
the process stops after the log write (`logOnly`), the database is behind.

**A database that is behind accepts nothing.** A credential is accepted only
when `applied` equals the epoch, the credential's row exists, and its owner's
row exists. A database that is behind refuses every credential until `sync`
applies the whole log and sets `applied` to the epoch. A restored database is
exactly a database that is behind by everything retired since its backup, so
it refuses everything until it has removed those rows
(`restore_refuses_until_sync`), and after that the retired ones are gone
(`retired_never_accepted`).

**Transient authentication state is restored empty.** Sessions, pending
artifacts, nonces, and device grants are not restored: `restore` installs the
backup's durable rows and no transient state. Everyone signs in again. A
session ended after the backup therefore cannot come back
(`restored_session_returns` is what happens otherwise).

## Design decisions

**The epoch is not in the database.** A database that stores the epoch
restores it together with the rows, compares equal to itself, and accepts
everything it holds (`epoch_in_database_accepts_revoked`).

**Refusing while behind is fail-closed, and it has an exit.** `sync` is
always allowed, needs only the log, and afterwards every credential that was
not retired is accepted again (`sync_restores_service`). An implementation
reads the epoch on a bounded interval; between a revocation elsewhere and the
next read a replica may honor the credential for at most that interval, which
`Hub.Lifecycle.Restore` states as its assumption.

**Deleting a principal and withdrawing a role are log entries.** A principal
row carries the identifier of its incarnation; a credential and a membership
name their owner's. Retiring a principal removes every row that names it, so
a restored principal that was deleted after the backup is removed by `sync`
along with its credentials and memberships, and cannot be signed in to in
the meantime because nothing is accepted.

## What backs each guard

* `retire`, `logOnly`: the log append is conditional on the log's length (an
  object-store precondition or a compare-and-swap on a durable row outside
  the restored database).
* `create`: the identifier comes from the external counter; the insert names
  the owner's row, which the statement locks.
* acceptance: `applied` is read with the credential row in one statement; the
  epoch is the replica's last read of the authority.

## Theorems

* `guards_backed`: every guard is backed.
* `check_iff`, `run_reaches`: the executable check decides the guard, and a
  replay takes only steps of the protocol.
* `Good.logged`: appending to the log keeps a database image consistent with
  it.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant.
* `log_grows`, `epoch_monotone`: the log is append-only.
* `accepted_not_retired`: an accepted credential, and its owner, are not in
  the log.
* `retired_never_accepted`: a credential retired at any time is accepted in
  no later state, across any number of restores.
* `deleted_principal_no_access`: no credential of a retired principal is
  accepted in any later state.
* `restore_refuses_until_sync`: a database restored from a backup older than
  the log accepts nothing.
* `restore_empties_transient`: a restore installs no transient state.
* `sync_always_allowed`, `sync_catches_up`: a database can always catch up.
* `sync_restores_service`: after catching up, every credential that was not
  retired and whose owner was not retired is accepted.
* `epoch_in_database_accepts_revoked`: with the epoch stored in the database,
  a restored database accepts a credential revoked after its backup.
* `restored_session_returns`: restoring sessions brings back a session that
  was ended after the backup.
* `Good.issued`, `Good.add`: a well-formed database stays well formed under a
  larger counter and when a fresh row is added.
-/

namespace Hub.Iam.Restore

/-! ## State -/

/-- What a durable identity row is. -/
inductive Kind where
  /-- One incarnation of a principal. -/
  | principal
  /-- A credential. -/
  | credential
  /-- A membership grant. -/
  | membership
  deriving DecidableEq, Repr

/-- A durable identity row. -/
structure Row where
  /-- The row's identifier, never reused. -/
  id : Nat
  /-- What the row is. -/
  kind : Kind
  /-- The identifier of the principal incarnation the row belongs to; a
  principal row names itself. -/
  owner : Nat
  deriving DecidableEq, Repr

/-- One database image. -/
structure Db where
  /-- The durable identity rows. -/
  rows : List Row
  /-- How many entries of the revocation log this image has applied. -/
  applied : Nat
  /-- Sessions and other transient authentication state. -/
  transient : List Nat
  deriving DecidableEq, Repr

/-- The database, the authority outside it, and the backups taken. -/
structure State where
  /-- The serving database. -/
  db : Db
  /-- The authority's log of retired identifiers, newest first. Its length
  is the revocation epoch. -/
  log : List Nat
  /-- The authority's identifier counter. -/
  issued : Nat
  /-- The backups, newest first. -/
  snapshots : List Db
  deriving DecidableEq, Repr

/-- A new deployment. -/
def State.initial : State :=
  { db := { rows := [], applied := 0, transient := [] }, log := [], issued := 0, snapshots := [] }

/-- Whether a database image has applied the whole log. -/
def current (s : State) : Bool :=
  decide (s.db.applied = s.log.length)

/-- Whether a credential is accepted: the database is current, the
credential's row exists, and its owner's row exists. -/
def accepts (s : State) (id : Nat) : Bool :=
  current s &&
    s.db.rows.any fun row =>
      decide (row.id = id) && decide (row.kind = .credential) &&
        s.db.rows.any fun owner => decide (owner.id = row.owner) && decide (owner.kind = .principal)

/-- The rows that do not name a retired identifier, as themselves or as their
owner. -/
def surviving (retired : List Nat) (rows : List Row) : List Row :=
  rows.filter fun row => !retired.contains row.id && !retired.contains row.owner

/-- One step. -/
inductive Event where
  /-- Create a principal. -/
  | createPrincipal
  /-- Create a credential or a membership for a principal. -/
  | create (kind : Kind) (owner : Nat)
  /-- Retire an identifier: log it and remove its rows. -/
  | retire (id : Nat)
  /-- The log write of a retirement whose database write did not happen. -/
  | logOnly (id : Nat)
  /-- Apply the whole log to the database. -/
  | sync
  /-- Take a backup. -/
  | snapshot
  /-- Restore the backup at the given position, newest first. -/
  | restore (index : Nat)
  /-- Record transient authentication state, such as a session. -/
  | signIn (session : Nat)
  /-- Remove transient authentication state. -/
  | signOut (session : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. Writes need a current database: a restored
deployment catches up before it changes identity state. -/
def Allowed (s : State) : Event → Prop
  | .createPrincipal => current s = true
  | .create kind owner =>
    current s = true ∧ kind ≠ .principal ∧
      ∃ row ∈ s.db.rows, row.id = owner ∧ row.kind = .principal
  | .retire id => current s = true ∧ ∃ row ∈ s.db.rows, row.id = id
  | .logOnly id => current s = true ∧ ∃ row ∈ s.db.rows, row.id = id
  | .sync => True
  | .snapshot => True
  | .restore index => index < s.snapshots.length
  | .signIn _ => current s = true
  | .signOut session => session ∈ s.db.transient

/-- What a step does. -/
def apply (s : State) : Event → State
  | .createPrincipal =>
    { s with
      db := { s.db with rows := s.db.rows ++ [⟨s.issued + 1, .principal, s.issued + 1⟩] }
      issued := s.issued + 1 }
  | .create kind owner =>
    { s with
      db := { s.db with rows := s.db.rows ++ [⟨s.issued + 1, kind, owner⟩] }
      issued := s.issued + 1 }
  | .retire id =>
    { s with
      db := { s.db with rows := surviving [id] s.db.rows, applied := s.db.applied + 1 }
      log := id :: s.log }
  | .logOnly id => { s with log := id :: s.log }
  | .sync => { s with db := { s.db with rows := surviving s.log s.db.rows, applied := s.log.length } }
  | .snapshot => { s with snapshots := s.db :: s.snapshots }
  | .restore index =>
    match s.snapshots[index]? with
    | some image => { s with db := { image with transient := [] } }
    | none => s
  | .signIn session => { s with db := { s.db with transient := session :: s.db.transient } }
  | .signOut session =>
    { s with db := { s.db with transient := s.db.transient.filter fun id => decide (id ≠ session) } }

/-- One step of the system. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-- The guards of the transitions and what backs each. -/
def guards : List Sql.GuardDecl :=
  [{ transition := "retire", guard := "the log has the length the writer read",
     backing := .compareAndSwap, row := "the authority's revocation log" },
   { transition := "retire", guard := "the row exists",
     backing := .compareAndSwap, row := "the row deleted" },
   { transition := "create", guard := "the owner's row exists",
     backing := .lockedRow, row := "the owner's principal row" },
   { transition := "create", guard := "the identifier is new",
     backing := .uniqueKey, row := "the authority's identifier counter" },
   { transition := "restore", guard := "the incarnation being installed is new",
     backing := .compareAndSwap, row := "the authority's deployment incarnation" },
   { transition := "sync", guard := "the database applies entries in log order",
     backing := .compareAndSwap, row := "the database's applied count" }]

/-- Every guard is backed. -/
theorem guards_backed : Sql.allBacked guards = true := by
  decide

/-- Why a step is refused. -/
inductive Refusal where
  /-- The database has not applied the whole revocation log. -/
  | behind
  /-- No row has this identifier, or the owner is not a principal. -/
  | noSuchRow
  /-- Create: a principal is created with `createPrincipal`. -/
  | wrongKind
  /-- Restore: no such backup. -/
  | noSuchSnapshot
  /-- Sign out: no such session. -/
  | noSuchSession
  deriving DecidableEq, Repr

/-- Whether a step is allowed can be computed. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> simp only [Allowed] <;> infer_instance

/-- The reason reported when a step is refused. -/
def reason (s : State) : Event → Refusal
  | .createPrincipal => .behind
  | .create kind _ =>
    firstFailure .noSuchRow [(current s, .behind), (decide (kind ≠ .principal), .wrongKind)]
  | .retire _ => firstFailure .noSuchRow [(current s, .behind)]
  | .logOnly _ => firstFailure .noSuchRow [(current s, .behind)]
  | .sync => .behind
  | .snapshot => .behind
  | .restore _ => .noSuchSnapshot
  | .signIn _ => .behind
  | .signOut _ => .noSuchSession

/-- Decides a step, naming a reason when it refuses. -/
def check (s : State) (e : Event) : Except Refusal Unit :=
  if Allowed s e then .ok () else .error (reason s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff {s : State} {e : Event} : check s e = .ok () ↔ Allowed s e := by
  unfold check
  split <;> simp [*]

/-- Replays steps from a state; a refused step changes nothing. -/
def run (s : State) (events : List Event) : List (Option Refusal) × State :=
  replay check apply s events

/-- A replay takes only steps of the protocol. -/
theorem run_reaches (s : State) (events : List Event) : Star Step s (run s events).2 :=
  replay_reaches (fun _ _ => check_iff.mp) s events

/-! ## The invariant -/

/-- A database image is consistent with a log: it has applied no more entries
than exist, its identifiers were issued, and no row names, as itself or as
its owner, any of the entries it has applied (the oldest `applied`). -/
structure Good (log : List Nat) (issued : Nat) (db : Db) : Prop where
  /-- The image has applied no more entries than the log holds. -/
  within : db.applied ≤ log.length
  /-- Every identifier in the image was issued. -/
  known : ∀ row ∈ db.rows, row.id ≤ issued ∧ row.owner ≤ issued
  /-- No row names an applied entry. -/
  absent : ∀ id ∈ log.drop (log.length - db.applied), ∀ row ∈ db.rows,
    row.id ≠ id ∧ row.owner ≠ id

/-- Appending to the log keeps every image consistent with it: the entries an
image has applied are the oldest ones, and those do not move. -/
theorem Good.logged {log : List Nat} {issued : Nat} {db : Db} (good : Good log issued db)
    (id : Nat) : Good (id :: log) issued db := by
  refine ⟨Nat.le_succ_of_le good.within, good.known, ?_⟩
  have within := good.within
  have shift : (id :: log).length - db.applied = (log.length - db.applied) + 1 := by
    simp only [List.length_cons]
    omega
  rw [shift, List.drop_succ_cons]
  exact good.absent

/-- Issuing more identifiers keeps every image consistent. -/
theorem Good.issued {log : List Nat} {issued : Nat} {db : Db} (good : Good log issued db) :
    Good log (issued + 1) db :=
  ⟨good.within, fun row mem => by
    have := good.known row mem
    omega, good.absent⟩

/-- What every reachable state satisfies. -/
structure Inv (s : State) : Prop where
  /-- The serving database is consistent with the log. -/
  serving : Good s.log s.issued s.db
  /-- Every backup is consistent with the log. -/
  backups : ∀ image ∈ s.snapshots, Good s.log s.issued image
  /-- Every retired identifier was issued. -/
  logged : ∀ id ∈ s.log, id ≤ s.issued

/-- A new deployment satisfies the invariant. -/
theorem Inv.initial : Inv State.initial :=
  ⟨⟨Nat.le_refl _, by simp [State.initial], by simp [State.initial]⟩, by simp [State.initial],
    by simp [State.initial]⟩

/-- Adding a row with a new identifier, owned by itself or by an existing
row, keeps the serving database consistent. -/
theorem Good.add {s : State} (inv : Inv s) {kind : Kind} {owner : Nat}
    (owned : owner = s.issued + 1 ∨ ∃ row ∈ s.db.rows, row.id = owner) :
    Good s.log (s.issued + 1)
      { s.db with rows := s.db.rows ++ [⟨s.issued + 1, kind, owner⟩] } := by
  have good := inv.serving
  refine ⟨good.within, ?_, ?_⟩
  · intro row mem
    simp only [List.mem_append, List.mem_singleton] at mem
    rcases mem with old | new
    · have := good.known row old
      omega
    · subst new
      rcases owned with self | ⟨other, held, named⟩
      · simp only
        omega
      · have := good.known other held
        simp only
        omega
  · intro id applied row mem
    have retired : id ≤ s.issued := inv.logged id (List.mem_of_mem_drop applied)
    simp only [List.mem_append, List.mem_singleton] at mem
    rcases mem with old | new
    · exact good.absent id applied row old
    · subst new
      refine ⟨by simp only; omega, ?_⟩
      rcases owned with self | ⟨other, held, named⟩
      · simp only
        omega
      · simp only
        rw [← named]
        exact (good.absent id applied other held).1

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  have good := inv.serving
  cases e with
  | createPrincipal =>
    exact ⟨Good.add inv (.inl rfl), fun image mem => (inv.backups image mem).issued,
      fun id mem => Nat.le_succ_of_le (inv.logged id mem)⟩
  | create kind owner =>
    obtain ⟨_, _, row, held, named, _⟩ := allowed
    exact ⟨Good.add inv (.inr ⟨row, held, named⟩), fun image mem => (inv.backups image mem).issued,
      fun id mem => Nat.le_succ_of_le (inv.logged id mem)⟩
  | retire id =>
    obtain ⟨caughtUp, row, held, named⟩ := allowed
    simp only [current, decide_eq_true_eq] at caughtUp
    refine ⟨⟨?_, ?_, ?_⟩, fun image mem => (inv.backups image mem).logged id, ?_⟩
    · simp only [apply, List.length_cons]
      omega
    · exact fun other mem => good.known other (List.mem_filter.mp mem).1
    · intro retired applied other mem
      have whole : retired ∈ id :: s.log := by
        simpa [apply, caughtUp] using applied
      have ⟨old, kept⟩ := List.mem_filter.mp mem
      simp only [List.contains_cons, List.contains_nil, Bool.or_false, Bool.and_eq_true,
        Bool.not_eq_true', beq_eq_false_iff_ne] at kept
      rcases List.mem_cons.mp whole with here | earlier
      · rw [here]
        exact kept
      · have before : retired ∈ s.log.drop (s.log.length - s.db.applied) := by
          simpa [caughtUp] using earlier
        exact good.absent retired before other old
    · intro retired mem
      rcases List.mem_cons.mp mem with here | earlier
      · rw [here, ← named]
        exact (good.known row held).1
      · exact inv.logged retired earlier
  | logOnly id =>
    obtain ⟨_, row, held, named⟩ := allowed
    refine ⟨good.logged id, fun image mem => (inv.backups image mem).logged id, ?_⟩
    intro retired mem
    rcases List.mem_cons.mp mem with here | earlier
    · rw [here, ← named]
      exact (good.known row held).1
    · exact inv.logged retired earlier
  | sync =>
    refine ⟨⟨Nat.le_refl _, fun row mem => good.known row (List.mem_filter.mp mem).1, ?_⟩,
      inv.backups, inv.logged⟩
    intro retired applied row mem
    have whole : retired ∈ s.log := by simpa [apply] using applied
    have kept := (List.mem_filter.mp mem).2
    simp only [Bool.and_eq_true, Bool.not_eq_true', List.contains_eq_mem,
      decide_eq_false_iff_not] at kept
    exact ⟨fun same => kept.1 (same ▸ whole), fun same => kept.2 (same ▸ whole)⟩
  | snapshot =>
    refine ⟨good, fun image mem => ?_, inv.logged⟩
    rcases List.mem_cons.mp mem with here | earlier
    · rw [here]
      exact good
    · exact inv.backups image earlier
  | restore index =>
    simp only [apply]
    split
    · next image found =>
      have ⟨within, known, absent⟩ := inv.backups image (List.mem_of_getElem? found)
      exact ⟨⟨within, known, absent⟩, inv.backups, inv.logged⟩
    · exact inv
  | signIn session => exact ⟨⟨good.within, good.known, good.absent⟩, inv.backups, inv.logged⟩
  | signOut session => exact ⟨⟨good.within, good.known, good.absent⟩, inv.backups, inv.logged⟩

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (inv : Inv s) (run : Star Step s t) : Inv t :=
  Star.invariant (inv := Inv) (step := Step) (fun _ _ held step => Inv.step held step) run inv

/-! ## Nothing retired is accepted again -/

/-- The log is append-only: an identifier that was retired stays in the log
through every step, restores included. -/
theorem log_grows {s t : State} (run : Star Step s t) {id : Nat} (retired : id ∈ s.log) :
    id ∈ t.log := by
  induction run with
  | refl => exact retired
  | tail _ step ih =>
    obtain ⟨e, _, rfl⟩ := step
    cases e with
    | retire other => exact List.mem_cons_of_mem _ ih
    | logOnly other => exact List.mem_cons_of_mem _ ih
    | restore index =>
      simp only [apply]
      split <;> exact ih
    | createPrincipal => exact ih
    | create kind owner => exact ih
    | sync => exact ih
    | snapshot => exact ih
    | signIn session => exact ih
    | signOut session => exact ih

/-- The revocation epoch never moves backwards. -/
theorem epoch_monotone {s t : State} (run : Star Step s t) : s.log.length ≤ t.log.length := by
  induction run with
  | refl => exact Nat.le_refl _
  | tail _ step ih =>
    obtain ⟨e, _, rfl⟩ := step
    cases e with
    | retire other => exact Nat.le_succ_of_le ih
    | logOnly other => exact Nat.le_succ_of_le ih
    | restore index =>
      simp only [apply]
      split <;> exact ih
    | createPrincipal => exact ih
    | create kind owner => exact ih
    | sync => exact ih
    | snapshot => exact ih
    | signIn session => exact ih
    | signOut session => exact ih

/-- An accepted credential has a row, with an owner's row, and neither its
identifier nor its owner's is in the revocation log. -/
theorem accepted_not_retired {s : State} (inv : Inv s) {id : Nat} (accepted : accepts s id = true) :
    ∃ row ∈ s.db.rows, row.id = id ∧ row.id ∉ s.log ∧ row.owner ∉ s.log := by
  simp only [accepts, current, Bool.and_eq_true, decide_eq_true_eq, List.any_eq_true] at accepted
  obtain ⟨caughtUp, row, held, ⟨named, _⟩, _⟩ := accepted
  have whole : ∀ retired ∈ s.log, row.id ≠ retired ∧ row.owner ≠ retired := by
    intro retired mem
    have applied : retired ∈ s.log.drop (s.log.length - s.db.applied) := by
      simpa [caughtUp] using mem
    exact inv.serving.absent retired applied row held
  exact ⟨row, held, named, fun mem => (whole row.id mem).1 rfl, fun mem => (whole row.owner mem).2 rfl⟩

/-- A credential retired at any time is accepted in no later state. Whatever
backups are restored afterwards, and in whatever order, the credential stays
refused: while the database is behind it accepts nothing, and catching up
removes the row. -/
theorem retired_never_accepted {s t : State} (inv : Inv s) {id : Nat} (retired : id ∈ s.log)
    (later : Star Step s t) : accepts t id = false := by
  cases decided : accepts t id with
  | false => rfl
  | true =>
    obtain ⟨row, _, named, notLogged, _⟩ := accepted_not_retired (inv.reach later) decided
    exact absurd (named ▸ log_grows later retired) notLogged

/-- No credential of a retired principal is accepted in any later state: a
principal deleted before a restore does not regain access through a
credential the backup still holds. -/
theorem deleted_principal_no_access {s t : State} (inv : Inv s) {principal : Nat}
    (retired : principal ∈ s.log) (later : Star Step s t) {row : Row} (held : row ∈ t.db.rows)
    (owned : row.owner = principal) : accepts t row.id = false := by
  have after := inv.reach later
  cases decided : accepts t row.id with
  | false => rfl
  | true =>
    simp only [accepts, current, Bool.and_eq_true, decide_eq_true_eq] at decided
    have applied : principal ∈ t.log.drop (t.log.length - t.db.applied) := by
      simpa [decided.1] using log_grows later retired
    exact absurd owned (after.serving.absent principal applied row held).2

/-- A database restored from a backup that has applied fewer entries than the
log now holds accepts no credential at all. -/
theorem restore_refuses_until_sync {s : State} {index : Nat} {image : Db}
    (found : s.snapshots[index]? = some image) (older : image.applied < s.log.length) (id : Nat) :
    accepts (apply s (.restore index)) id = false := by
  have behind : image.applied ≠ s.log.length := by omega
  simp [accepts, current, apply, found, behind]

/-- A restore installs no transient authentication state. -/
theorem restore_empties_transient {s : State} {index : Nat} (exists_ : index < s.snapshots.length) :
    (apply s (.restore index)).db.transient = [] := by
  simp only [apply]
  split
  · rfl
  · next missing =>
    have := List.getElem?_eq_none_iff.mp missing
    omega

/-- A database can always catch up with the log. -/
theorem sync_always_allowed (s : State) : Allowed s .sync :=
  trivial

/-- After catching up the database is current: from every state, behind or
not, a state that accepts credentials again is one step away. -/
theorem sync_catches_up (s : State) : CanReach Step (fun t => current t = true) s :=
  .after ⟨.sync, trivial, rfl⟩ (.now (by simp [current, apply]))

/-- After catching up, every credential that was not retired, and whose owner
was not retired, is accepted: refusing while behind loses nothing that was
not revoked. -/
theorem sync_restores_service {s : State} {row owner : Row} (held : row ∈ s.db.rows)
    (credential : row.kind = .credential) (ownerHeld : owner ∈ s.db.rows)
    (owns : owner.id = row.owner) (principal : owner.kind = .principal)
    (kept : row.id ∉ s.log) (ownerKept : row.owner ∉ s.log) (ownerSelf : owner.owner ∉ s.log) :
    accepts (apply s .sync) row.id = true := by
  have survives : row ∈ surviving s.log s.db.rows :=
    List.mem_filter.mpr ⟨held, by simp [kept, ownerKept]⟩
  have ownerSurvives : owner ∈ surviving s.log s.db.rows :=
    List.mem_filter.mpr ⟨ownerHeld, by simp [owns, ownerKept, ownerSelf]⟩
  simp only [accepts, current, apply, decide_true, Bool.true_and, List.any_eq_true,
    Bool.and_eq_true, decide_eq_true_eq]
  exact ⟨row, survives, ⟨rfl, credential⟩, owner, ownerSurvives, owns, principal⟩

/-! ## Why the epoch is outside the database, and why sessions are not restored -/

/-- Acceptance with the epoch stored in the database: there is nothing
outside to be behind, so a row that exists is accepted. -/
def acceptsInDatabase (s : State) (id : Nat) : Bool :=
  s.db.rows.any fun row => decide (row.id = id) && decide (row.kind = .credential)

/-- A principal with one credential is backed up; the credential is revoked;
the backup is restored. -/
def revokedThenRestored : State :=
  (run State.initial [.createPrincipal, .create .credential 1, .snapshot, .retire 2, .restore 0]).2

/-- With the epoch in the database, the restored database accepts the
credential that was revoked after its backup. With the epoch outside, the
restored database accepts nothing, and after catching up the credential is
gone while the epoch is unchanged. -/
theorem epoch_in_database_accepts_revoked :
    acceptsInDatabase revokedThenRestored 2 = true ∧
      accepts revokedThenRestored 2 = false ∧
      accepts (apply revokedThenRestored .sync) 2 = false ∧
      (apply revokedThenRestored .sync).db.rows = [⟨1, .principal, 1⟩] := by
  decide

/-- A restore that also installs the backup's transient state. -/
def restoreWithTransient (s : State) (index : Nat) : State :=
  match s.snapshots[index]? with
  | some image => { s with db := image }
  | none => s

/-- A session exists when the backup is taken and is ended afterwards.
Restoring transient state brings the ended session back; the specified
restore leaves none. -/
theorem restored_session_returns :
    let ended := (run State.initial [.signIn 9, .snapshot, .signOut 9]).2
    ended.db.transient = [] ∧ (restoreWithTransient ended 0).db.transient = [9] ∧
      (apply ended (.restore 0)).db.transient = [] := by
  decide

end Hub.Iam.Restore
