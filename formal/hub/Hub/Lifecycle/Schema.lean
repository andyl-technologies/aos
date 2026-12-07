import Hub.Lifecycle.Trace

/-!
# Schema lineage, admission, and rolling migration

A Hub database outlives many binaries. This module specifies what a binary
does when it meets a database, how the schema moves forward while replicas of
two releases run side by side, and what every replica must keep checking so
that it never commits against a schema it does not understand.

## The schema row

A database carries exactly one schema row:

* `lineage` names the family of schemas the database belongs to. It is written
  once, when the database is created, and never changes. It contains no
  generation number: two databases of the same family at different generations
  have the same lineage.
* `generation` is the number of the last migration script recorded as applied.
* `requires` is the oldest binary generation that can still serve this schema.
  Scripts that only add (a new table, a nullable column) leave it alone;
  a script that removes or tightens something an older binary uses raises it.
* `migrating` and `progress` are the per-script ledger: the script for
  `generation + 1` has been started, and this many of its statements have been
  applied.

A binary knows its lineage, the newest generation it has scripts for, and the
oldest generation it can migrate from (`Binary`). The scripts form one ordered
catalogue shared by every binary that knows them; a released script never
changes. Each script states `needs`, the oldest binary generation that
tolerates the schema it produces (`Catalogue`).

## Admission

`admit` is the decision a binary takes before it writes anything:

* an empty database is initialized;
* a database of another lineage is refused;
* a database whose `requires` is above the binary's newest generation is
  refused: it was migrated past this binary, and running would be a downgrade;
* a database older than the binary's oldest generation is refused: an
  intermediate release must upgrade it first;
* a database that is not exactly one well-formed schema row is refused;
* anything else is adopted, and `plan` lists the scripts to run, in order.

The decision never compares the lineage with a string that embeds the binary's
generation. `legacyAdmit` states the rule that does, and `legacy_strands`
shows it refuses every database created by an earlier release.

## Migration

Migration runs under one exclusive, session-scoped lock (an advisory lock held
by the migrating connection). The database releases it when the session ends,
and a session that has ended issues no statement, so holding it is checked in
the same step as every statement it protects. One script is applied at a time:

1. `start` marks the row `migrating` and, if the script raises `requires`,
   raises it now, before the first statement, so that no replica the script
   excludes can commit against a half-applied script.
2. `statement` applies the next statement. Every statement is replay-safe:
   applying one that is already applied changes nothing.
3. `finish` records `generation + 1` and clears the ledger, in one row update
   guarded by the old generation.

On an engine whose schema statements are transactional, the three steps are
one transaction. On an engine whose schema statements commit one by one, they
are separate, and a crash may fall between any two. The next migrator finds
the row `migrating` and replays the script from its first statement; replay
safety makes that the same as resuming at the first unapplied statement.
Initializing an empty database is `create` followed by ordinary migration, so
a crash during initialization resumes too.

## Rolling upgrade: the two-phase rule

During an upgrade, replicas of release N and release N+1 serve together. The
rule that makes this safe has two parts.

* *Expand.* The script for generation `g + 1` must be tolerated by a binary
  whose newest generation is `g`: `needs (g + 1) ≤ g`. `start` refuses a
  script that breaks this. So migrating to the next generation never stops
  the release being replaced.
* *Contract.* A script that raises `requires` is admitted only when every
  registered replica runs a binary at or above the new floor. Each serving
  replica holds a durable registration row naming its binary generation.
  `start` reads those rows while holding the lock on the schema row, and
  registration takes the same row lock, so the two are serialized.

A registration row left by a dead replica is removed by `evict`. Eviction is
never needed for safety, only to unblock a contracting script.

## What every replica keeps checking

Registration is not what keeps a replica safe; the commit guard is. Every
transaction a replica commits carries the schema row as a guard: it commits
only if the row still has the replica's lineage, a generation at least the
binary's newest, and `requires` at most the binary's newest. The guard is a
comparison on the single schema row, which the transaction locks.

A replica also re-reads the schema row and its own registration on a bounded
interval and before each iteration of a background loop (`recheck`). When the
check fails it stops serving and abandons open work. It begins work only
within `Timing.interval` of its last successful check, by its own monotonic
clock; no clock is shared.

## Continued elsewhere

Three matters this module leaves open are specified in their own modules.
`Hub.Lifecycle.Registration` separates the two ways a registration ends
(eviction by an operator, and lapse on the registry's clock), gives a
transaction a deadline, and makes the step that raises the floor wait, so
that the commit guard here never has to abort open work;
`Hub.Lifecycle.Fleet` runs that machine and this one as one.
`Hub.Lifecycle.Ledger` records migration progress per statement, for an
engine whose schema statements commit one at a time: it does not need the
assumption made here that every statement is safe to replay, and it resumes
an interrupted initialization. `Hub.Lifecycle.Backup` says which schema
generations of a backup a binary can restore.

## Theorems

* `State.put_same`, `State.put_other`: what a lookup returns after one
  replica is replaced.
* `mem_scripts`, `scripts_length`: a migration plan is the contiguous run of
  generations above the recorded one, up to the binary's newest.
* `admit_adopt_iff`: a database is adopted exactly when it has the binary's
  lineage, is not older than the binary can migrate from, and has not been
  migrated past the binary.
* `admit_refuses_without_plan`: a refused database has an empty plan.
* `lineage_adopts_older`: a database created by an earlier release is adopted
  by every later release that can still migrate from its generation.
* `legacy_strands`: the rule that compares an identity embedding the
  generation refuses every database created by an earlier release.
* `legacy_forward_dead`: under that rule the only databases admitted are those
  already at the binary's generation, so its forward-migration branch never
  runs.
* `Timing.standard_valid`: the deployed re-check interval is positive.
* `check_sound`, `check_complete`: `check` accepts exactly the allowed steps.
-/

namespace Hub.Lifecycle.Schema

/-! ## Binaries, scripts, and the schema row -/

/-- What a binary knows about schemas. -/
structure Binary where
  /-- The schema family the binary serves. -/
  lineage : Nat
  /-- The oldest generation the binary can migrate from. A binary that still
  carries every script has zero here. -/
  oldest : Nat
  /-- The newest generation the binary has a script for. Its code expects a
  schema at least this new. -/
  newest : Nat
  deriving DecidableEq, Repr

/-- The ordered migration scripts. Script `g` takes generation `g - 1` to `g`.
A released script never changes, so every binary that knows script `g` agrees
on it. -/
structure Catalogue where
  /-- The oldest binary generation that tolerates the schema script `g`
  produces. A script that only adds states zero. -/
  needs : Nat → Nat
  /-- The number of statements in script `g`. -/
  length : Nat → Nat

/-- The two-phase rule as a property of a whole catalogue: every script is
tolerated by the binary one generation behind it. -/
structure Catalogue.Valid (cat : Catalogue) : Prop where
  /-- Script `g + 1` does not exclude a binary whose newest generation is `g`. -/
  tolerant : ∀ g, cat.needs (g + 1) ≤ g

/-- The single schema row of a database. -/
structure Row where
  /-- The schema family, fixed when the database is created. -/
  lineage : Nat
  /-- The last script recorded as applied. -/
  generation : Nat
  /-- The oldest binary generation that can serve this schema. -/
  requires : Nat
  /-- The script for `generation + 1` has been started and not finished. -/
  migrating : Bool
  /-- How many statements of the started script have been applied. -/
  progress : Nat
  deriving DecidableEq, Repr

/-- A binary may take the migration lock and migrate this database. -/
abbrev Adoptable (b : Binary) (w : Row) : Prop :=
  w.lineage = b.lineage ∧ b.oldest ≤ w.generation ∧ w.requires ≤ b.newest

/-- A binary may serve this database: the schema is at least as new as the
binary's code expects and has not been migrated past the binary. -/
abbrev Servable (b : Binary) (w : Row) : Prop :=
  w.lineage = b.lineage ∧ b.newest ≤ w.generation ∧ w.requires ≤ b.newest

/-! ## Admission -/

/-- What a binary finds when it inspects a database before writing. -/
inductive Stored where
  /-- No schema object exists. -/
  | empty
  /-- Exactly one well-formed schema row. -/
  | marked (row : Row)
  /-- Anything else: tables without a row, several rows, an unreadable row. -/
  | malformed
  deriving DecidableEq, Repr

/-- The admission decision. -/
inductive Verdict where
  /-- Create the schema row and run every script. -/
  | initialize
  /-- Take the migration lock, run the planned scripts, then serve. -/
  | adopt
  /-- Refused: the database belongs to another schema family. -/
  | foreignLineage
  /-- Refused: the database is older than this binary can migrate from. -/
  | tooOld
  /-- Refused: the database was migrated past this binary. -/
  | downgrade
  /-- Refused: the database is not empty and not one well-formed row. -/
  | malformed
  deriving DecidableEq, Repr

/-- The admission decision, taken before any write. -/
def admit (b : Binary) : Stored → Verdict
  | .empty => .initialize
  | .malformed => .malformed
  | .marked w =>
    if w.lineage ≠ b.lineage then .foreignLineage
    else if b.newest < w.requires then .downgrade
    else if w.generation < b.oldest then .tooOld
    else .adopt

/-- The generations above `low` up to `high`, in order. -/
def scripts (low high : Nat) : List Nat :=
  (List.range (high - low)).map (· + low + 1)

/-- The scripts a binary runs against a database, in order. A database whose
row is `migrating` has its started script first in the plan; that script is
replayed from its first statement. -/
def plan (b : Binary) (stored : Stored) : List Nat :=
  match admit b stored, stored with
  | .initialize, _ => scripts b.oldest b.newest
  | .adopt, .marked w => scripts w.generation b.newest
  | _, _ => []

/-- A plan is the contiguous run of generations above the recorded one. -/
theorem mem_scripts {low high t : Nat} : t ∈ scripts low high ↔ low < t ∧ t ≤ high := by
  simp only [scripts, List.mem_map, List.mem_range]
  constructor
  · rintro ⟨i, hi, rfl⟩; omega
  · intro h; exact ⟨t - low - 1, by omega, by omega⟩

/-- A plan has one script per missing generation. -/
theorem scripts_length (low high : Nat) : (scripts low high).length = high - low := by
  simp [scripts]

/-- A database is adopted exactly when it has the binary's lineage, is not
older than the binary can migrate from, and was not migrated past it. -/
theorem admit_adopt_iff {b : Binary} {w : Row} : admit b (.marked w) = .adopt ↔ Adoptable b w := by
  simp only [admit]
  constructor
  · intro h
    split at h
    · cases h
    · split at h
      · cases h
      · split at h
        · cases h
        · rename_i h1 h2 h3
          exact ⟨Decidable.of_not_not h1, by omega, by omega⟩
  · rintro ⟨h1, h2, h3⟩
    have n2 : ¬ b.newest < w.requires := by omega
    have n3 : ¬ w.generation < b.oldest := by omega
    simp [h1, n2, n3]

/-- A refused database has an empty plan: refusal happens before any write. -/
theorem admit_refuses_without_plan {b : Binary} {stored : Stored}
    (notInit : admit b stored ≠ .initialize) (notAdopt : admit b stored ≠ .adopt) :
    plan b stored = [] := by
  unfold plan
  split
  · rename_i h; exact absurd h notInit
  · rename_i h; exact absurd h notAdopt
  · rfl

/-- A database created by an earlier release, at generation `created` with
nothing excluded since, is adopted by every release of the same lineage that
can still migrate from that generation. -/
theorem lineage_adopts_older (b : Binary) {created : Nat} (reachable : b.oldest ≤ created)
    (older : created ≤ b.newest) :
    admit b (.marked ⟨b.lineage, created, created, false, 0⟩) = .adopt :=
  admit_adopt_iff.mpr ⟨rfl, reachable, older⟩

/-! ## The identity that embeds the generation -/

/-- A database under the rule reported of the current code: the identity is
the pair of schema family and the generation of the binary that created it,
and the version row counts applied scripts. -/
structure LegacyDatabase where
  /-- The family and the creating binary's generation, stored as one value. -/
  identity : Nat × Nat
  /-- The number of scripts recorded as applied. -/
  version : Nat
  deriving DecidableEq, Repr

/-- The database a binary of generation `newest` creates under that rule. -/
def legacyCreate (lineage newest : Nat) : LegacyDatabase :=
  ⟨(lineage, newest), newest⟩

/-- Admission under that rule: the stored identity must equal the binary's
own, and the version must be between one and the binary's generation. -/
def legacyAdmit (lineage newest : Nat) (db : LegacyDatabase) : Bool :=
  decide (db.identity = (lineage, newest)) && decide (1 ≤ db.version) &&
    decide (db.version ≤ newest)

/-- The rule refuses every database created by an earlier release, although
it has the right family and a version the binary could migrate from. -/
theorem legacy_strands (lineage : Nat) {older newer : Nat} (earlier : older < newer) :
    legacyAdmit lineage newer (legacyCreate lineage older) = false := by
  have : ¬ ((lineage, older) = (lineage, newer)) := by
    intro h; injection h with _ h; omega
  simp [legacyAdmit, legacyCreate, this]

/-- Under the rule, an admitted database that some release created is already
at the binary's generation: the forward-migration branch is never taken. -/
theorem legacy_forward_dead {lineage created newest : Nat}
    (admitted : legacyAdmit lineage newest (legacyCreate lineage created) = true) :
    created = newest := by
  simp only [legacyAdmit, legacyCreate, Bool.and_eq_true] at admitted
  injection of_decide_eq_true admitted.1.1

/-! ## Timing -/

/-- The protocol's one time constant, in seconds of a replica's own clock. -/
structure Timing where
  /-- The longest a replica serves on the strength of one schema check. -/
  interval : Nat
  deriving Repr

/-- A replica must be able to begin work after a check. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- The interval is not empty. -/
  positive : 0 < tm.interval

/-- The deployed constant: a replica re-checks the schema row every 30 seconds. -/
def Timing.standard : Timing := { interval := 30 }

/-- The deployed re-check interval is positive. -/
theorem Timing.standard_valid : Timing.standard.Valid := ⟨by decide⟩

/-! ## State -/

/-- Where a replica process is in its life. -/
inductive Phase where
  /-- No process. -/
  | down
  /-- A process that is not serving: it has not registered yet, or it stopped
  because a check failed. -/
  | starting
  /-- A registered process that serves requests. -/
  | serving
  deriving DecidableEq, Repr

/-- One replica's volatile state. A crash loses all of it. -/
structure Replica where
  /-- The binary this process runs. -/
  binary : Binary
  /-- Whether the process exists and serves. -/
  phase : Phase
  /-- The replica's own clock at its last successful schema check. -/
  checkedAt : Time
  /-- The replica's own clock when its open unit of work began, if one is open. -/
  work : Option Time
  /-- While migrating: how many statements of the started script this session
  has executed. -/
  cursor : Nat
  deriving Repr

/-- A committed transaction, with the schema row its guard compared. -/
structure Commit where
  /-- The binary that committed. -/
  binary : Binary
  /-- The lineage of the schema row at the commit. -/
  lineage : Nat
  /-- The generation of the schema row at the commit. -/
  generation : Nat
  /-- The `requires` of the schema row at the commit. -/
  requires : Nat
  deriving DecidableEq, Repr

/-- The database and every replica. -/
structure State where
  /-- The schema row, or `none` for an empty database. -/
  row : Option Row
  /-- The session holding the migration lock. -/
  lock : Option Nat
  /-- The registration rows: replica and its binary's newest generation. -/
  registry : List (Nat × Nat)
  /-- Each replica's volatile state. -/
  replicas : Nat → Replica
  /-- Every committed transaction, newest first. Kept to state the theorems. -/
  commits : List Commit
  /-- Every generation a `finish` recorded, newest first. Kept to state that
  each script is recorded once. -/
  finished : List Nat

/-- A replica with no process. -/
def Replica.absent : Replica :=
  { binary := ⟨0, 0, 0⟩, phase := .down, checkedAt := 0, work := none, cursor := 0 }

/-- An empty database and no process. -/
def State.initial : State :=
  { row := none, lock := none, registry := [], replicas := fun _ => .absent, commits := [],
    finished := [] }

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

/-- Whether a replica's periodic check passes: the schema row is servable by
its binary and its registration row is present. -/
def fresh (s : State) (r : Nat) : Bool :=
  match s.row with
  | some w =>
    decide (Servable (s.replicas r).binary w) &&
      decide ((r, (s.replicas r).binary.newest) ∈ s.registry)
  | none => false

/-! ## Steps -/

/-- One step of one replica, of the operator, or of the environment. -/
inductive Event where
  /-- A process starts with a binary. It does not serve yet. -/
  | boot (replica : Nat) (binary : Binary)
  /-- A process takes the migration lock. -/
  | acquire (replica : Nat)
  /-- The lock holder gives the lock up. -/
  | release (replica : Nat)
  /-- The lock holder creates the schema row of an empty database. -/
  | create (replica : Nat)
  /-- The lock holder starts the next script. -/
  | start (replica : Nat)
  /-- The lock holder applies the next statement of the started script. -/
  | statement (replica : Nat)
  /-- The lock holder records the started script as applied. -/
  | finish (replica : Nat)
  /-- A process registers and begins serving. `now` is its own clock. -/
  | register (replica : Nat) (now : Time)
  /-- A serving replica re-reads the schema row and its registration. -/
  | recheck (replica : Nat) (now : Time)
  /-- A serving replica begins a unit of work. -/
  | begin (replica : Nat) (now : Time)
  /-- A replica commits its open work, guarded by the schema row. -/
  | commit (replica : Nat)
  /-- A replica abandons its open work. -/
  | abort (replica : Nat)
  /-- The operator, or an expiry, removes a registration row. -/
  | evict (replica : Nat)
  /-- A process dies. A graceful stop is the same step. -/
  | crash (replica : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen.

What backs each guard: `acquire`, `release`, and the three migration steps
are statements of the session that holds the session-scoped lock. `create` is
an insert into a table whose single row is enforced by a unique key. `start`
and `finish` are updates of the schema row that compare its generation and
`migrating` flag. `start` reads the registration rows while it holds the
schema row's lock, and `register` writes its row under the same lock. `commit`
compares the schema row, which the committing transaction locks. -/
def Allowed (cat : Catalogue) (tm : Timing) (s : State) : Event → Prop
  | .boot r _ => (s.replicas r).phase = .down
  | .acquire r => (s.replicas r).phase ≠ .down ∧ s.lock = none
  | .release r => s.lock = some r
  | .create r => s.lock = some r ∧ s.row = none
  | .start r =>
    s.lock = some r ∧ ∃ w, s.row = some w ∧ w.lineage = (s.replicas r).binary.lineage ∧
      w.migrating = false ∧ (s.replicas r).binary.oldest ≤ w.generation ∧
      w.generation < (s.replicas r).binary.newest ∧
      w.requires ≤ (s.replicas r).binary.newest ∧
      cat.needs (w.generation + 1) ≤ w.generation ∧
      ∀ e ∈ s.registry, cat.needs (w.generation + 1) ≤ e.2
  | .statement r =>
    s.lock = some r ∧ ∃ w, s.row = some w ∧ w.lineage = (s.replicas r).binary.lineage ∧
      w.migrating = true ∧ w.generation < (s.replicas r).binary.newest ∧
      (s.replicas r).cursor < cat.length (w.generation + 1)
  | .finish r =>
    s.lock = some r ∧ ∃ w, s.row = some w ∧ w.lineage = (s.replicas r).binary.lineage ∧
      w.migrating = true ∧ w.generation < (s.replicas r).binary.newest ∧
      (s.replicas r).cursor = cat.length (w.generation + 1)
  | .register r _ =>
    (s.replicas r).phase ≠ .down ∧ ∃ w, s.row = some w ∧ Servable (s.replicas r).binary w
  | .recheck r _ => (s.replicas r).phase = .serving
  | .begin r now =>
    (s.replicas r).phase = .serving ∧ (s.replicas r).work = none ∧
      now < (s.replicas r).checkedAt + tm.interval
  | .commit r =>
    (s.replicas r).work.isSome = true ∧
      ∃ w, s.row = some w ∧ Servable (s.replicas r).binary w
  | .abort r => (s.replicas r).work.isSome = true
  | .evict _ => True
  | .crash r => (s.replicas r).phase ≠ .down

/-- What a step does. -/
def apply (cat : Catalogue) (s : State) : Event → State
  | .boot r b =>
    s.put r { binary := b, phase := .starting, checkedAt := 0, work := none, cursor := 0 }
  | .acquire r => { s.put r { s.replicas r with cursor := 0 } with lock := some r }
  | .release _ => { s with lock := none }
  | .create r =>
    { s with
      row := some
        { lineage := (s.replicas r).binary.lineage, generation := (s.replicas r).binary.oldest,
          requires := (s.replicas r).binary.oldest, migrating := false, progress := 0 } }
  | .start r =>
    match s.row with
    | some w =>
      { s.put r { s.replicas r with cursor := 0 } with
        row := some
          { w with
            migrating := true, progress := 0,
            requires := max w.requires (cat.needs (w.generation + 1)) } }
    | none => s
  | .statement r =>
    match s.row with
    | some w =>
      { s.put r { s.replicas r with cursor := (s.replicas r).cursor + 1 } with
        row := some { w with progress := max w.progress ((s.replicas r).cursor + 1) } }
    | none => s
  | .finish _ =>
    match s.row with
    | some w =>
      { s with
        row := some { w with generation := w.generation + 1, migrating := false, progress := 0 }
        finished := (w.generation + 1) :: s.finished }
    | none => s
  | .register r now =>
    { s.put r
        { s.replicas r with phase := .serving, checkedAt := max (s.replicas r).checkedAt now } with
      registry := (r, (s.replicas r).binary.newest) :: s.registry.filter (·.1 ≠ r) }
  | .recheck r now =>
    if fresh s r then
      s.put r { s.replicas r with checkedAt := max (s.replicas r).checkedAt now }
    else s.put r { s.replicas r with phase := .starting, work := none }
  | .begin r now => s.put r { s.replicas r with work := some now }
  | .commit r =>
    match s.row with
    | some w =>
      { s.put r { s.replicas r with work := none } with
        commits := ⟨(s.replicas r).binary, w.lineage, w.generation, w.requires⟩ :: s.commits }
    | none => s
  | .abort r => s.put r { s.replicas r with work := none }
  | .evict j => { s with registry := s.registry.filter (·.1 ≠ j) }
  | .crash r =>
    { s.put r { s.replicas r with phase := .down, work := none, cursor := 0 } with
      lock := if s.lock = some r then none else s.lock }

/-- Any allowed step. -/
abbrev Step (cat : Catalogue) (tm : Timing) : State → State → Prop :=
  StepOf (Allowed cat tm) (apply cat)

/-! ## Deciding a step -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- Boot: the replica already has a process. -/
  | alreadyRunning
  /-- The replica has no process. -/
  | notRunning
  /-- Acquire: another session holds the migration lock. -/
  | lockHeld
  /-- A migration step by a session that does not hold the lock. -/
  | lockNotHeld
  /-- Create: the database already has a schema row. -/
  | notEmpty
  /-- The database has no schema row. -/
  | noSchema
  /-- The schema row belongs to another lineage. -/
  | foreignLineage
  /-- Start: a script is already started and must be finished first. -/
  | migrationInProgress
  /-- Statement or finish: no script is started. -/
  | noMigration
  /-- Start: the database is older than this binary can migrate from. -/
  | tooOld
  /-- The binary has no script for the next generation. -/
  | unknownScript
  /-- The schema was migrated past this binary. -/
  | downgrade
  /-- Start: the script would exclude the binary one generation behind it. -/
  | breaksTwoPhase
  /-- Start: the script would exclude a registered replica. -/
  | excludesRegistered
  /-- Statement: this session has executed every statement of the script. -/
  | scriptComplete
  /-- Finish: this session has not executed every statement of the script. -/
  | scriptIncomplete
  /-- Register or commit: the schema is older than this binary's code expects. -/
  | notMigrated
  /-- The replica is not serving. -/
  | notServing
  /-- Begin: the replica already has work open. -/
  | workOpen
  /-- Commit or abort: the replica has no work open. -/
  | noWork
  /-- Begin: the last successful schema check is too old. -/
  | stale
  deriving DecidableEq, Repr

/-- Decides whether a step is allowed and says why not. `none` accepts. -/
def check (cat : Catalogue) (tm : Timing) (s : State) : Event → Option Refusal
  | .boot r _ => firstFailure [(decide ((s.replicas r).phase = .down), .alreadyRunning)]
  | .acquire r =>
    firstFailure
      [(decide ((s.replicas r).phase ≠ .down), .notRunning), (decide (s.lock = none), .lockHeld)]
  | .release r => firstFailure [(decide (s.lock = some r), .lockNotHeld)]
  | .create r =>
    firstFailure [(decide (s.lock = some r), .lockNotHeld), (decide (s.row = none), .notEmpty)]
  | .start r =>
    match s.row with
    | none => firstFailure [(decide (s.lock = some r), .lockNotHeld), (false, .noSchema)]
    | some w =>
      firstFailure
        [(decide (s.lock = some r), .lockNotHeld),
         (decide (w.lineage = (s.replicas r).binary.lineage), .foreignLineage),
         (decide (w.migrating = false), .migrationInProgress),
         (decide ((s.replicas r).binary.oldest ≤ w.generation), .tooOld),
         (decide (w.generation < (s.replicas r).binary.newest), .unknownScript),
         (decide (w.requires ≤ (s.replicas r).binary.newest), .downgrade),
         (decide (cat.needs (w.generation + 1) ≤ w.generation), .breaksTwoPhase),
         (decide (∀ e ∈ s.registry, cat.needs (w.generation + 1) ≤ e.2), .excludesRegistered)]
  | .statement r =>
    match s.row with
    | none => firstFailure [(decide (s.lock = some r), .lockNotHeld), (false, .noSchema)]
    | some w =>
      firstFailure
        [(decide (s.lock = some r), .lockNotHeld),
         (decide (w.lineage = (s.replicas r).binary.lineage), .foreignLineage),
         (decide (w.migrating = true), .noMigration),
         (decide (w.generation < (s.replicas r).binary.newest), .unknownScript),
         (decide ((s.replicas r).cursor < cat.length (w.generation + 1)), .scriptComplete)]
  | .finish r =>
    match s.row with
    | none => firstFailure [(decide (s.lock = some r), .lockNotHeld), (false, .noSchema)]
    | some w =>
      firstFailure
        [(decide (s.lock = some r), .lockNotHeld),
         (decide (w.lineage = (s.replicas r).binary.lineage), .foreignLineage),
         (decide (w.migrating = true), .noMigration),
         (decide (w.generation < (s.replicas r).binary.newest), .unknownScript),
         (decide ((s.replicas r).cursor = cat.length (w.generation + 1)), .scriptIncomplete)]
  | .register r _ =>
    match s.row with
    | none =>
      firstFailure [(decide ((s.replicas r).phase ≠ .down), .notRunning), (false, .noSchema)]
    | some w =>
      firstFailure
        [(decide ((s.replicas r).phase ≠ .down), .notRunning),
         (decide (w.lineage = (s.replicas r).binary.lineage), .foreignLineage),
         (decide ((s.replicas r).binary.newest ≤ w.generation), .notMigrated),
         (decide (w.requires ≤ (s.replicas r).binary.newest), .downgrade)]
  | .recheck r _ => firstFailure [(decide ((s.replicas r).phase = .serving), .notServing)]
  | .begin r now =>
    firstFailure
      [(decide ((s.replicas r).phase = .serving), .notServing),
       (decide ((s.replicas r).work = none), .workOpen),
       (decide (now < (s.replicas r).checkedAt + tm.interval), .stale)]
  | .commit r =>
    match s.row with
    | none => firstFailure [((s.replicas r).work.isSome, .noWork), (false, .noSchema)]
    | some w =>
      firstFailure
        [((s.replicas r).work.isSome, .noWork),
         (decide (w.lineage = (s.replicas r).binary.lineage), .foreignLineage),
         (decide ((s.replicas r).binary.newest ≤ w.generation), .notMigrated),
         (decide (w.requires ≤ (s.replicas r).binary.newest), .downgrade)]
  | .abort r => firstFailure [((s.replicas r).work.isSome, .noWork)]
  | .evict _ => none
  | .crash r => firstFailure [(decide ((s.replicas r).phase ≠ .down), .notRunning)]

/-- A step the check accepts is allowed. -/
theorem check_sound {cat : Catalogue} {tm : Timing} {s : State} {e : Event}
    (accepted : check cat tm s e = none) : Allowed cat tm s e := by
  cases e with
  | boot r b =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact accepted.1
  | acquire r =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact ⟨accepted.1, accepted.2.1⟩
  | release r =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact accepted.1
  | create r =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact ⟨accepted.1, accepted.2.1⟩
  | start r =>
    simp only [check] at accepted
    split at accepted
    · simp only [firstFailure_cons] at accepted
      cases accepted.2.1
    · rename_i w hw
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      obtain ⟨h0, h1, h2, h3, h4, h5, h6, h7, _⟩ := accepted
      exact ⟨h0, w, hw, h1, h2, h3, h4, h5, h6, h7⟩
  | statement r =>
    simp only [check] at accepted
    split at accepted
    · simp only [firstFailure_cons] at accepted
      cases accepted.2.1
    · rename_i w hw
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      obtain ⟨h0, h1, h2, h3, h4, _⟩ := accepted
      exact ⟨h0, w, hw, h1, h2, h3, h4⟩
  | finish r =>
    simp only [check] at accepted
    split at accepted
    · simp only [firstFailure_cons] at accepted
      cases accepted.2.1
    · rename_i w hw
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      obtain ⟨h0, h1, h2, h3, h4, _⟩ := accepted
      exact ⟨h0, w, hw, h1, h2, h3, h4⟩
  | register r now =>
    simp only [check] at accepted
    split at accepted
    · simp only [firstFailure_cons] at accepted
      cases accepted.2.1
    · rename_i w hw
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      obtain ⟨h0, h1, h2, h3, _⟩ := accepted
      exact ⟨h0, w, hw, h1, h2, h3⟩
  | recheck r now =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact accepted.1
  | «begin» r now =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact ⟨accepted.1, accepted.2.1, accepted.2.2.1⟩
  | commit r =>
    simp only [check] at accepted
    split at accepted
    · simp only [firstFailure_cons] at accepted
      cases accepted.2.1
    · rename_i w hw
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      obtain ⟨h0, h1, h2, h3, _⟩ := accepted
      exact ⟨h0, w, hw, h1, h2, h3⟩
  | abort r =>
    simp only [check, firstFailure_cons] at accepted
    exact accepted.1
  | evict r => trivial
  | crash r =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact accepted.1

/-- An allowed step is accepted. -/
theorem check_complete {cat : Catalogue} {tm : Timing} {s : State} {e : Event}
    (allowed : Allowed cat tm s e) : check cat tm s e = none := by
  have empty : firstFailure ([] : List (Bool × Refusal)) = none := rfl
  cases e with
  | boot r b =>
    simp only [check, firstFailure_cons, decide_eq_true_eq]
    exact ⟨allowed, empty⟩
  | acquire r =>
    simp only [check, firstFailure_cons, decide_eq_true_eq]
    exact ⟨allowed.1, allowed.2, empty⟩
  | release r =>
    simp only [check, firstFailure_cons, decide_eq_true_eq]
    exact ⟨allowed, empty⟩
  | create r =>
    simp only [check, firstFailure_cons, decide_eq_true_eq]
    exact ⟨allowed.1, allowed.2, empty⟩
  | start r =>
    obtain ⟨h0, w, hw, h1, h2, h3, h4, h5, h6, h7⟩ := allowed
    simp only [check, hw, firstFailure_cons, decide_eq_true_eq]
    exact ⟨h0, h1, h2, h3, h4, h5, h6, h7, empty⟩
  | statement r =>
    obtain ⟨h0, w, hw, h1, h2, h3, h4⟩ := allowed
    simp only [check, hw, firstFailure_cons, decide_eq_true_eq]
    exact ⟨h0, h1, h2, h3, h4, empty⟩
  | finish r =>
    obtain ⟨h0, w, hw, h1, h2, h3, h4⟩ := allowed
    simp only [check, hw, firstFailure_cons, decide_eq_true_eq]
    exact ⟨h0, h1, h2, h3, h4, empty⟩
  | register r now =>
    obtain ⟨h0, w, hw, h1, h2, h3⟩ := allowed
    simp only [check, hw, firstFailure_cons, decide_eq_true_eq]
    exact ⟨h0, h1, h2, h3, empty⟩
  | recheck r now =>
    simp only [check, firstFailure_cons, decide_eq_true_eq]
    exact ⟨allowed, empty⟩
  | «begin» r now =>
    simp only [check, firstFailure_cons, decide_eq_true_eq]
    exact ⟨allowed.1, allowed.2.1, allowed.2.2, empty⟩
  | commit r =>
    obtain ⟨h0, w, hw, h1, h2, h3⟩ := allowed
    simp only [check, hw, firstFailure_cons, decide_eq_true_eq]
    exact ⟨h0, h1, h2, h3, empty⟩
  | abort r =>
    simp only [check, firstFailure_cons]
    exact ⟨allowed, empty⟩
  | evict r => rfl
  | crash r =>
    simp only [check, firstFailure_cons, decide_eq_true_eq]
    exact ⟨allowed, empty⟩

end Hub.Lifecycle.Schema
