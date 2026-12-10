import Hub.Sql.Isolation

/-!
# A small concrete database

`Hub.Sql.Batch` and `Hub.Sql.Isolation` are stated over an abstract database.
This module is one concrete database small enough to write down in a test
vector: rows named by table and key, each with a version and a value. It gives
statements and transactions over those rows a meaning, and proves that the
meaning is the abstract one. The reference executable replays vectors against
it, and an implementation's database layer can be driven by the same vectors.

## Rows and conditions

A `Row` has a `table`, a `key` unique within the table, a `version` that every
update increments, and a `value`. A `Cond` is one conjunct of a `WHERE`
clause: a row is present or absent, or has a given version or value. A
statement's conditions may name any row, which is how a guard on another table
is written.

## Statements

A `Statement` is an action on one row, the conditions under which it acts, and
optionally the exact row count the batch asserts.

```text
insert    INSERT ... SELECT ... WHERE conds    1 row, or 0 when conds fail;
                                               a present key is a unique violation
update    UPDATE ... SET value WHERE conds     1 row when present and conds hold
touch     UPDATE ... SET c = c WHERE conds     1 row when present and conds hold;
                                               changes nothing (a row lock)
delete    DELETE ... WHERE conds               1 row when present and conds hold
assert    INSERT assertion row, ok = conds     always attempted; CHECK (ok = 1)
                                               fails when conds do not hold
```

A statement either reports a row count and a new database, or raises an SQL
error (`SqlError`). The distinction matters. A row count that differs from the
asserted one aborts the batch only because the batch checks it. An error
aborts the transaction on every engine with no help from the caller. `assert`
is the statement that turns a condition into an error, which is why a batch
that ends with one is all-or-nothing even where counts go unchecked.

`runBatch` runs a list of statements and reports the committed database, or
the position of the failing statement and why (`Refusal`).
`runBatch_eq_run` proves it is `Batch.run` over the statements' abstract
meaning (`Statement.toStmt`), so every theorem of `Hub.Sql.Batch` applies.

## Transactions

A `Tx` is a transaction for `Hub.Sql.Isolation`: the rows it locks first, the
conditions it reads from a snapshot (`observe`), and a batch of statements
whose conditions are evaluated at commit. `Tx.toTxn` is its abstract meaning.
A statement condition is evaluated at commit, so it should be a condition the
database really does evaluate then: one on the row the statement writes, or
one protected by a lock in `locks`. A condition on another, unprotected row
belongs in `observe`.

## Theorems

* `Statement.step_ok`, `Statement.step_error`: a statement passes its batch
  exactly when its abstract guard holds, and leaves what its abstract write
  leaves.
* `runBatch_eq_run`: the concrete batch commits exactly when the abstract one
  does, to the same database.
* `runBatch_error_index`: the reported failing position is the abstract
  model's first failure.
-/

namespace Hub.Sql.Rows

/-! ## Rows -/

/-- One row. -/
structure Row where
  /-- The table the row is in. -/
  table : String
  /-- The row's unique key within its table. -/
  key : String
  /-- The row's version; every update increments it. -/
  version : Nat
  /-- The row's value. -/
  value : String
  deriving DecidableEq, Repr

/-- A database: its rows. -/
abbrev Db := List Row

/-- Whether a row is the one named. -/
def Row.named (table key : String) (row : Row) : Bool :=
  row.table == table && row.key == key

/-- The row with a key, if present. -/
def find (db : Db) (table key : String) : Option Row :=
  db.find? (Row.named table key)

/-- One conjunct of a `WHERE` clause. -/
inductive Cond where
  /-- The row exists. -/
  | present (table key : String)
  /-- The row does not exist. -/
  | absent (table key : String)
  /-- The row exists with this version. -/
  | versionIs (table key : String) (version : Nat)
  /-- The row exists with this value. -/
  | valueIs (table key : String) (value : String)
  deriving DecidableEq, Repr

/-- Whether a condition holds. -/
def Cond.holds (db : Db) : Cond → Bool
  | .present table key => (find db table key).isSome
  | .absent table key => (find db table key).isNone
  | .versionIs table key version => (find db table key).any (·.version == version)
  | .valueIs table key value => (find db table key).any (·.value == value)

/-- Whether every condition holds. -/
def holdsAll (db : Db) (conds : List Cond) : Bool :=
  conds.all (·.holds db)

/-! ## Statements -/

/-- What a statement does to its row. -/
inductive Action where
  /-- Insert the row with version 1. -/
  | insert (table key value : String)
  /-- Set the row's value and increment its version. -/
  | update (table key value : String)
  /-- Update the row to itself: take its lock and count it. -/
  | touch (table key : String)
  /-- Delete the row. -/
  | delete (table key : String)
  /-- Insert an assertion row whose check constraint requires the
  statement's conditions. -/
  | assert (table key : String)
  deriving DecidableEq, Repr

/-- One statement of a batch. -/
structure Statement where
  /-- What it does. -/
  action : Action
  /-- The conditions of its `WHERE` clause, or for `assert` the conditions
  the constraint requires. -/
  conds : List Cond
  /-- The exact row count the batch asserts, or `none` for no assertion. -/
  expect : Option Nat
  deriving DecidableEq, Repr

/-- An error the database raises. It aborts the transaction on every engine. -/
inductive SqlError where
  /-- An insert of a key that is present. -/
  | uniqueViolation
  /-- An assertion row whose `ok` is not 1. -/
  | checkFailed
  deriving DecidableEq, Repr

/-- Executes one statement: the rows affected and the database afterwards, or
an error. -/
def Statement.exec (st : Statement) (db : Db) : Except SqlError (Nat × Db) :=
  let matched := holdsAll db st.conds
  match st.action with
  | .insert table key value =>
    if !matched then .ok (0, db)
    else if (find db table key).isSome then .error .uniqueViolation
    else .ok (1, db ++ [{ table, key, version := 1, value }])
  | .update table key value =>
    if matched && (find db table key).isSome then
      .ok (1, db.map fun row =>
        if row.named table key then { row with version := row.version + 1, value } else row)
    else .ok (0, db)
  | .touch table key =>
    if matched && (find db table key).isSome then .ok (1, db) else .ok (0, db)
  | .delete table key =>
    if matched && (find db table key).isSome then
      .ok (1, db.filter fun row => !row.named table key)
    else .ok (0, db)
  | .assert table key =>
    if (find db table key).isSome then .error .uniqueViolation
    else if matched then .ok (1, db ++ [{ table, key, version := 1, value := "ok" }])
    else .error .checkFailed

/-- Why a statement failed its batch. -/
inductive Refusal where
  /-- The statement affected a different number of rows than asserted. -/
  | rowCount (expected actual : Nat)
  /-- The statement inserted a key that is present. -/
  | uniqueViolation
  /-- The final assertion's constraint failed. -/
  | checkFailed
  deriving DecidableEq, Repr

/-- Executes one statement inside a checked batch: the database afterwards,
or why the batch fails here. -/
def Statement.step (st : Statement) (db : Db) : Except Refusal Db :=
  match st.exec db with
  | .error .uniqueViolation => .error .uniqueViolation
  | .error .checkFailed => .error .checkFailed
  | .ok (rows, db') =>
    match st.expect with
    | none => .ok db'
    | some expected => if rows == expected then .ok db' else .error (.rowCount expected rows)

/-- Runs a checked batch: the committed database, or the position of the
failing statement and the reason. Nothing is written on failure. -/
def runBatch : List Statement → Db → Except (Nat × Refusal) Db
  | [], db => .ok db
  | st :: rest, db =>
    match st.step db with
    | .error reason => .error (0, reason)
    | .ok db' =>
      match runBatch rest db' with
      | .error (index, reason) => .error (index + 1, reason)
      | .ok done => .ok done

/-- The abstract meaning of a statement: its guard is that it neither errs
nor misses its asserted count, and its write is what it does to the rows. -/
def Statement.toStmt (st : Statement) : Stmt Db :=
  { guard := fun db =>
      match st.step db with
      | .ok _ => true
      | .error _ => false
    write := fun db =>
      match st.exec db with
      | .ok (_, db') => db'
      | .error _ => db }

/-- A statement that passes leaves what its abstract write leaves. -/
theorem Statement.step_ok {st : Statement} {db db' : Db} (h : st.step db = .ok db') :
    st.toStmt.guard db = true ∧ st.toStmt.write db = db' := by
  simp only [toStmt, h, true_and]
  simp only [step] at h
  split at h
  · cases h
  · cases h
  · rename_i rows after exec_eq
    rw [exec_eq]
    split at h
    · cases h
      rfl
    · split at h
      · cases h
        rfl
      · cases h

/-- A statement that fails has a false abstract guard. -/
theorem Statement.step_error {st : Statement} {db : Db} {reason : Refusal}
    (h : st.step db = .error reason) : st.toStmt.guard db = false := by
  simp [toStmt, h]

/-- The concrete batch commits exactly when the abstract one does, and to the
same database. -/
theorem runBatch_eq_run (batch : List Statement) (db : Db) :
    (runBatch batch db).toOption = Batch.run (batch.map Statement.toStmt) db := by
  induction batch generalizing db with
  | nil => rfl
  | cons st rest ih =>
    cases h : st.step db with
    | error reason =>
      simp [runBatch, h, Batch.run, Statement.step_error h, Except.toOption]
    | ok db' =>
      obtain ⟨guard, write⟩ := Statement.step_ok h
      simp only [runBatch, h, List.map_cons, Batch.run, guard, ite_true, write, ← ih db']
      cases runBatch rest db' with
      | error failure => rfl
      | ok done => rfl

/-- The position a failed concrete batch reports is the abstract model's
first failing statement. -/
theorem runBatch_error_index {batch : List Statement} {db : Db} {index : Nat}
    {reason : Refusal} (h : runBatch batch db = .error (index, reason)) :
    Batch.firstFailure (batch.map Statement.toStmt) db = some index := by
  induction batch generalizing db index with
  | nil => cases h
  | cons st rest ih =>
    cases hs : st.step db with
    | error why =>
      simp only [runBatch, hs, Except.error.injEq, Prod.mk.injEq] at h
      simp [Batch.firstFailure, Statement.step_error hs, h.1]
    | ok db' =>
      obtain ⟨guard, write⟩ := Statement.step_ok hs
      simp only [runBatch, hs] at h
      cases hr : runBatch rest db' with
      | ok done => simp [hr] at h
      | error failure =>
        obtain ⟨at_rest, why⟩ := failure
        simp only [hr, Except.error.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        simp [Batch.firstFailure, guard, write, ih hr]

/-! ## Transactions -/

/-- A transaction over rows. Locks are named by strings, by convention
`table/key`. -/
structure Tx where
  /-- The transaction's name, for reports. -/
  name : String
  /-- The rows locked before anything else is read. -/
  locks : List String
  /-- The conditions read from the snapshot taken when it begins. -/
  observe : List Cond
  /-- The statements; their conditions are evaluated at commit. -/
  statements : List Statement
  deriving DecidableEq, Repr

/-- The abstract meaning of a transaction over rows. -/
def Tx.toTxn (tx : Tx) : Txn String Db :=
  { locks := tx.locks
    observed := fun db => holdsAll db tx.observe
    backed := fun db =>
      match runBatch tx.statements db with
      | .ok _ => true
      | .error _ => false
    write := fun db =>
      match runBatch tx.statements db with
      | .ok done => done
      | .error _ => db }

/-- Runs a schedule of transactions over rows under one mode. -/
def runSchedule (mode : Mode) (txs : List Tx) (db : Db) (events : List Event) : Conc Db :=
  run mode (txs.map Tx.toTxn) (.start db) events

/-- Whether both modes leave the same rows. -/
def schedulesAgree (txs : List Tx) (db : Db) (events : List Event) : Bool :=
  agree (txs.map Tx.toTxn) db events

end Hub.Sql.Rows
