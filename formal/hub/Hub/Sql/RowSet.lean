import Hub.Sql.Rows

/-!
# Set-valued statements in the concrete row database

A statement of `Hub.Sql.Rows` acts on one row named by table and key, so its
row count is 0 or 1. Many Hub statements are not like that: "cancel every
ticket of this cache", "mark every job of this plan applied", "delete every
expired reservation of this organization". Their `WHERE` matches a set of
rows, and the batch asserts *how many*: the caller counted the rows when it
planned the mutation, and a different count at execution means the set changed
underneath it.

This module adds such statements to the concrete database and proves they are
checked-batch statements in the sense of `Hub.Sql.Batch`, so everything proved
there holds of batches that mix single-row and set-valued statements.

## Statements

A `Where` selects rows of one table by a conjunction of row filters: the row's
value, its version, or membership of its key in a list. A `SetStatement` is an
action on every selected row, the batch-level conditions under which it acts
(conditions on any row, as in `Hub.Sql.Rows`), and the row count the batch
asserts.

```text
update   UPDATE t SET value = ? WHERE filters AND conds   every selected row: version + 1
touch    UPDATE t SET c = c WHERE filters AND conds       every selected row: unchanged (row locks)
delete   DELETE FROM t WHERE filters AND conds            every selected row: removed
```

The count is the number of rows selected when the conditions hold, and 0 when
they do not. A set-valued statement raises no SQL error: it inserts nothing,
so there is no key to collide.

`Op` is a statement of either kind, and `runOps` runs a mixed batch.

## What an implementer must do

* Assert the count of every set-valued statement that carries a
  precondition. `expect = n` means "exactly the `n` rows I planned for are
  still there and still match"; with no assertion a statement that matches
  nothing lets the batch commit having done nothing.
* Make a retried batch refuse itself. A set-valued update whose filter tests
  the value it replaces matches no row the second time (`update_consumes`),
  so with a positive asserted count a replay rolls back
  (`update_replay_refused`).
* Remember what a count does not say. It says how many rows matched, not
  which. Where the identity of the rows matters, filter by an explicit key
  list or by a claim value this batch wrote.

## What backs the guard

A set-valued statement's filters are predicates on the rows the statement
itself writes, so they are evaluated against the newest committed rows while
those rows are locked: `Hub.Sql.Backing.compareAndSwap`. Its batch-level
conditions on other rows are as in `Hub.Sql.Rows`: evaluated when the batch
runs, and atomic with it only under the discipline of `Hub.Sql.Isolation`.
The asserted count detects rows that left the set. A row that *joins* the set
between planning and execution is detected by the count too, but only because
the count is exact; an assertion of "at least one row" would not see it.

## Theorems

* `SetStatement.exec_count`: the reported count is the number of selected
  rows when the conditions hold, and 0 otherwise.
* `SetStatement.exec_unmatched`: a statement whose conditions fail changes
  nothing.
* `update_length`, `update_unselected`, `update_selected`: an update keeps
  the number of rows, leaves unselected rows as they were, and gives every
  selected row the new value and the next version.
* `touch_unchanged`: a touch changes nothing.
* `delete_length`, `delete_unselected`, `delete_none_selected`: a delete
  removes exactly the counted rows, keeps every other row, and leaves no
  selected row.
* `SetStatement.step_count`: a statement that passes with an asserted count
  affected exactly that many rows.
* `Op.step_ok`, `Op.step_error`: a statement of either kind passes exactly
  when its abstract guard holds, and leaves what its abstract write leaves.
* `runOps_eq_run`: a mixed batch commits exactly when the abstract checked
  batch does, to the same rows.
* `runOps_error_index`: the failing position reported is the abstract
  model's first failing statement.
* `commitOps_all_or_nothing`: after a mixed batch the database is untouched
  or holds every statement's effect.
* `update_consumes`: an update that filters on the value it replaces leaves
  no row selected.
* `update_replay_refused`: such an update, asserted to affect at least one
  row, fails when run a second time.
* `single_agrees`: a set-valued update of one key list entry affects the
  same count as the single-row update when the key is present once.
-/

namespace Hub.Sql.RowSet

open Hub.Sql.Rows

/-! ## Selecting rows -/

/-- One conjunct of a set-valued `WHERE` clause, about the row itself. -/
inductive Filter where
  /-- The row has this value. -/
  | valueIs (value : String)
  /-- The row has this version. -/
  | versionIs (version : Nat)
  /-- The row's key is one of these. -/
  | keyIn (keys : List String)
  deriving DecidableEq, Repr

/-- Whether a row passes a filter. -/
def Filter.holds (row : Row) : Filter → Bool
  | .valueIs value => row.value == value
  | .versionIs version => row.version == version
  | .keyIn keys => keys.contains row.key

/-- The rows a statement acts on: the rows of one table that pass every
filter. -/
structure Where where
  /-- The table. -/
  table : String
  /-- The row filters, all of which must hold. -/
  filters : List Filter
  deriving DecidableEq, Repr

/-- Whether a row is selected. -/
def Where.selects (w : Where) (row : Row) : Bool :=
  row.table == w.table && w.filters.all (·.holds row)

/-- How many rows are selected. -/
def Where.count (w : Where) (db : Db) : Nat :=
  (db.filter w.selects).length

/-! ## Statements -/

/-- What a set-valued statement does to every selected row. -/
inductive SetAction where
  /-- Set the value and increment the version. -/
  | update (value : String)
  /-- Update the row to itself: take its lock and count it. -/
  | touch
  /-- Delete the row. -/
  | delete
  deriving DecidableEq, Repr

/-- One set-valued statement of a batch. -/
structure SetStatement where
  /-- What it does to each selected row. -/
  action : SetAction
  /-- The rows it selects. -/
  target : Where
  /-- Batch-level conditions of its `WHERE` clause, on any rows. -/
  conds : List Cond
  /-- The exact row count the batch asserts, or `none` for no assertion. -/
  expect : Option Nat
  deriving DecidableEq, Repr

/-- The row an update leaves in place of a selected row. -/
def bump (value : String) (row : Row) : Row :=
  { row with version := row.version + 1, value }

/-- The database after an action on the selected rows. -/
def SetAction.apply (target : Where) (db : Db) : SetAction → Db
  | .update value => db.map fun row => if target.selects row then bump value row else row
  | .touch => db
  | .delete => db.filter fun row => !target.selects row

/-- Executes one set-valued statement: the rows affected and the database
afterwards. -/
def SetStatement.exec (st : SetStatement) (db : Db) : Nat × Db :=
  if holdsAll db st.conds then (st.target.count db, st.action.apply st.target db) else (0, db)

/-- Executes one set-valued statement inside a checked batch: the database
afterwards, or the row-count mismatch that fails the batch. -/
def SetStatement.step (st : SetStatement) (db : Db) : Except Refusal Db :=
  match st.expect with
  | none => .ok (st.exec db).2
  | some expected =>
    if (st.exec db).1 == expected then .ok (st.exec db).2
    else .error (.rowCount expected (st.exec db).1)

/-- The reported count is the number of selected rows when the conditions
hold, and 0 otherwise. -/
theorem SetStatement.exec_count (st : SetStatement) (db : Db) :
    (st.exec db).1 = if holdsAll db st.conds then st.target.count db else 0 := by
  unfold SetStatement.exec
  split <;> rfl

/-- A statement whose conditions fail changes nothing. -/
theorem SetStatement.exec_unmatched {st : SetStatement} {db : Db}
    (fails : holdsAll db st.conds = false) : st.exec db = (0, db) := by
  simp [SetStatement.exec, fails]

/-- An update keeps the number of rows. -/
theorem update_length (target : Where) (value : String) (db : Db) :
    ((SetAction.update value).apply target db).length = db.length := by
  simp [SetAction.apply]

/-- An update leaves every unselected row as it was. -/
theorem update_unselected {target : Where} {value : String} {db : Db} {row : Row}
    (mem : row ∈ db) (other : target.selects row = false) :
    row ∈ (SetAction.update value).apply target db := by
  simp only [SetAction.apply, List.mem_map]
  exact ⟨row, mem, by simp [other]⟩

/-- An update gives every selected row the new value and the next version,
and keeps its table and key. -/
theorem update_selected {target : Where} {value : String} {db : Db} {row : Row}
    (mem : row ∈ db) (selected : target.selects row = true) :
    { row with version := row.version + 1, value } ∈ (SetAction.update value).apply target db := by
  simp only [SetAction.apply, List.mem_map]
  exact ⟨row, mem, by simp [selected, bump]⟩

/-- A touch changes nothing: it only locks and counts. -/
theorem touch_unchanged (target : Where) (db : Db) : SetAction.touch.apply target db = db :=
  rfl

/-- A delete removes exactly the rows it counts. -/
theorem delete_length (target : Where) (db : Db) :
    (SetAction.delete.apply target db).length + target.count db = db.length := by
  simp only [SetAction.apply, Where.count]
  induction db with
  | nil => rfl
  | cons row rest ih =>
    cases selected : target.selects row <;> simp [selected] <;> omega

/-- A delete keeps every unselected row. -/
theorem delete_unselected {target : Where} {db : Db} {row : Row} (mem : row ∈ db)
    (other : target.selects row = false) : row ∈ SetAction.delete.apply target db := by
  simp [SetAction.apply, mem, other]

/-- After a delete no selected row is left. -/
theorem delete_none_selected (target : Where) (db : Db) :
    target.count (SetAction.delete.apply target db) = 0 := by
  simp [SetAction.apply, Where.count, List.filter_filter]

/-- **The asserted count is exact.** A statement that passes with an asserted
count affected exactly that many rows: when the count is positive its
conditions held and exactly that many rows were selected. -/
theorem SetStatement.step_count {st : SetStatement} {db db' : Db} {expected : Nat}
    (asserted : st.expect = some expected) (passed : st.step db = .ok db') :
    (st.exec db).1 = expected ∧ db' = (st.exec db).2 ∧
      (0 < expected → holdsAll db st.conds = true ∧ st.target.count db = expected) := by
  simp only [SetStatement.step, asserted] at passed
  split at passed
  · next same =>
    cases passed
    have count : (st.exec db).1 = expected := by simpa using same
    refine ⟨count, rfl, fun positive => ?_⟩
    rw [SetStatement.exec_count] at count
    cases held : holdsAll db st.conds with
    | true => simpa [held] using count
    | false =>
      simp [held] at count
      omega
  · cases passed

/-! ## Mixed batches -/

/-- A statement of a batch: one row by key, or a set of rows. -/
inductive Op where
  /-- A single-row statement of `Hub.Sql.Rows`. -/
  | one (st : Statement)
  /-- A set-valued statement. -/
  | many (st : SetStatement)
  deriving DecidableEq, Repr

/-- Executes one statement of either kind inside a checked batch. -/
def Op.step : Op → Db → Except Refusal Db
  | .one st => st.step
  | .many st => st.step

/-- Runs a checked batch of statements of either kind: the committed
database, or the position of the failing statement and the reason. Nothing is
written on failure. -/
def runOps : List Op → Db → Except (Nat × Refusal) Db
  | [], db => .ok db
  | op :: rest, db =>
    match op.step db with
    | .error reason => .error (0, reason)
    | .ok db' =>
      match runOps rest db' with
      | .error (index, reason) => .error (index + 1, reason)
      | .ok done => .ok done

/-- The database after a batch: the committed rows, or the rows before it
when it rolled back. -/
def commitOps (batch : List Op) (db : Db) : Db :=
  match runOps batch db with
  | .ok done => done
  | .error _ => db

/-- The abstract meaning of a set-valued statement: its guard is that its
count is the asserted one, and its write is what it does to the rows. -/
def SetStatement.toStmt (st : SetStatement) : Stmt Db :=
  Stmt.counted (fun db => (st.exec db).1) st.expect (fun db => (st.exec db).2)

/-- The abstract meaning of a statement of either kind. -/
def Op.toStmt : Op → Stmt Db
  | .one st => st.toStmt
  | .many st => st.toStmt

/-- A statement that passes leaves what its abstract write leaves. -/
theorem Op.step_ok {op : Op} {db db' : Db} (h : op.step db = .ok db') :
    op.toStmt.guard db = true ∧ op.toStmt.write db = db' := by
  cases op with
  | one st => exact Statement.step_ok h
  | many st =>
    simp only [Op.step, SetStatement.step] at h
    simp only [Op.toStmt, SetStatement.toStmt, Stmt.counted]
    cases asserted : st.expect with
    | none =>
      simp only [asserted] at h
      cases h
      exact ⟨rfl, rfl⟩
    | some expected =>
      simp only [asserted] at h
      split at h
      · next same =>
        cases h
        exact ⟨same, rfl⟩
      · cases h

/-- A statement that fails has a false abstract guard. -/
theorem Op.step_error {op : Op} {db : Db} {reason : Refusal} (h : op.step db = .error reason) :
    op.toStmt.guard db = false := by
  cases op with
  | one st => exact Statement.step_error h
  | many st =>
    simp only [Op.step, SetStatement.step] at h
    simp only [Op.toStmt, SetStatement.toStmt, Stmt.counted]
    cases asserted : st.expect with
    | none =>
      simp only [asserted] at h
      cases h
    | some expected =>
      simp only [asserted] at h
      split at h
      · cases h
      · next differs => simpa using differs

/-- **Mixed batches are checked batches.** A batch of single-row and
set-valued statements commits exactly when the abstract checked batch does,
and to the same database. Every theorem of `Hub.Sql.Batch` therefore holds of
it. -/
theorem runOps_eq_run (batch : List Op) (db : Db) :
    (runOps batch db).toOption = Batch.run (batch.map Op.toStmt) db := by
  induction batch generalizing db with
  | nil => rfl
  | cons op rest ih =>
    cases h : op.step db with
    | error reason => simp [runOps, h, Batch.run, Op.step_error h, Except.toOption]
    | ok db' =>
      obtain ⟨guard, write⟩ := Op.step_ok h
      simp only [runOps, h, List.map_cons, Batch.run, guard, ite_true, write, ← ih db']
      cases runOps rest db' with
      | error failure => rfl
      | ok done => rfl

/-- The position a failed batch reports is the abstract model's first
failing statement. -/
theorem runOps_error_index {batch : List Op} {db : Db} {index : Nat} {reason : Refusal}
    (h : runOps batch db = .error (index, reason)) :
    Batch.firstFailure (batch.map Op.toStmt) db = some index := by
  induction batch generalizing db index with
  | nil => cases h
  | cons op rest ih =>
    cases hs : op.step db with
    | error why =>
      simp only [runOps, hs, Except.error.injEq, Prod.mk.injEq] at h
      simp [Batch.firstFailure, Op.step_error hs, h.1]
    | ok db' =>
      obtain ⟨guard, write⟩ := Op.step_ok hs
      simp only [runOps, hs] at h
      cases hr : runOps rest db' with
      | ok done => simp [hr] at h
      | error failure =>
        obtain ⟨at_rest, why⟩ := failure
        simp only [hr, Except.error.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        simp [Batch.firstFailure, guard, write, ih hr]

/-- **All or nothing.** After a mixed batch the database is untouched,
because some statement's count or constraint failed, or holds every
statement's effect in order. A set-valued statement that matched fewer rows
than asserted leaves none of the batch's writes behind, including the rows it
did match. -/
theorem commitOps_all_or_nothing (batch : List Op) (db : Db) :
    (¬ Batch.Holds (batch.map Op.toStmt) db ∧ commitOps batch db = db) ∨
      (Batch.Holds (batch.map Op.toStmt) db ∧
        commitOps batch db = Batch.writes (batch.map Op.toStmt) db) := by
  have same : commitOps batch db = Batch.commit (batch.map Op.toStmt) db := by
    have := runOps_eq_run batch db
    unfold commitOps Batch.commit
    cases h : runOps batch db with
    | ok done => simp [h, Except.toOption] at this; simp [← this]
    | error failure => simp [h, Except.toOption] at this; simp [← this]
  rw [same]
  exact Batch.commit_all_or_nothing _ db

/-! ## Replay -/

/-- An update that filters on the value it replaces leaves no row selected:
the rows it changed no longer match, and the rows it did not change did not
match before. -/
theorem update_consumes {target : Where} {old value : String} (differs : value ≠ old)
    (filtered : Filter.valueIs old ∈ target.filters) (db : Db) :
    target.count ((SetAction.update value).apply target db) = 0 := by
  have unselected : ∀ row : Row, target.selects (bump value row) = false := by
    intro row
    simp only [Where.selects, Bool.and_eq_false_iff, List.all_eq_false]
    exact .inr ⟨_, filtered, by simp [Filter.holds, bump, differs]⟩
  simp only [Where.count, SetAction.apply, List.length_eq_zero_iff, List.filter_eq_nil_iff,
    List.mem_map]
  rintro row ⟨before, _, rfl⟩
  split
  · rw [unselected]
    exact Bool.false_ne_true
  · assumption

/-- **A replayed set-valued update refuses itself.** An update that filters
on the value it replaces and is asserted to affect at least one row fails when
run again on the database its first run left, whatever its other conditions
answer the second time. -/
theorem update_replay_refused {st : SetStatement} {old value : String} {expected : Nat}
    {db db' : Db} (action : st.action = .update value) (differs : value ≠ old)
    (filtered : Filter.valueIs old ∈ st.target.filters) (asserted : st.expect = some expected)
    (positive : 0 < expected) (first : st.step db = .ok db') :
    st.step db' = .error (.rowCount expected 0) := by
  obtain ⟨_, rfl, matched⟩ := SetStatement.step_count asserted first
  obtain ⟨held, _⟩ := matched positive
  have gone : (st.exec (st.exec db).2).1 = 0 := by
    rw [SetStatement.exec_count]
    split
    · simp only [SetStatement.exec, held, ite_true, action]
      exact update_consumes differs filtered db
    · rfl
  simp only [SetStatement.step, asserted, gone]
  have : (0 == expected) = false := by simp; omega
  simp [this]

/-- A set-valued update that names one key affects one row exactly when the
single-row update of that key does, in a table where the key is present
once: the two forms agree where both apply. -/
theorem single_agrees (table key value : String) (db : Db)
    (once : (db.filter (Row.named table key)).length = 1) :
    ({ action := .update value, target := ⟨table, [.keyIn [key]]⟩, conds := [],
       expect := some 1 } : SetStatement).step db =
      .ok ((SetAction.update value).apply ⟨table, [.keyIn [key]]⟩ db) ∧
    (find db table key).isSome = true := by
  have same : (⟨table, [.keyIn [key]]⟩ : Where).selects = Row.named table key := by
    funext row
    simp only [Where.selects, Filter.holds, Row.named, List.all_cons, List.all_nil, Bool.and_true,
      List.contains_cons, List.contains_nil, Bool.or_false]
  constructor
  · simp [SetStatement.step, SetStatement.exec, holdsAll, Where.count, same, once]
  · unfold find
    cases found : db.find? (Row.named table key) with
    | some _ => rfl
    | none =>
      have := List.find?_eq_none.mp found
      have : db.filter (Row.named table key) = [] := by
        simpa [List.filter_eq_nil_iff] using this
      simp [this] at once

end Hub.Sql.RowSet
