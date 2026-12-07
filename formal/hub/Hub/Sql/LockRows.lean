import Hub.Sql.Locks
import Hub.Sql.Rows

/-!
# Statement-time locks over the concrete row database

`Hub.Sql.Locks` is stated over an abstract database and abstract row names.
This module instantiates it for the row database of `Hub.Sql.Rows`, so that a
schedule with statement-time locks, waits, a deadlock, a victim, and a retry
can be written down as a test vector and replayed by the reference executable
and by an implementation's database layer.

A `LockTx` is a transaction whose statements each name the row they lock, by
convention `table/key`, and the conditions they read from their own snapshot.
Its `commit` is a checked batch of `Hub.Sql.Rows` statements: the conditions
evaluated on rows the transaction holds, and the writes. A lock order is a
list of row names, earliest first; a row not in the list ranks after every
row that is.

## Theorems

* `LockTx.toProg_atomic`: the atomic step a row transaction stands for is
  "every read condition holds and the commit batch commits".
* `rankOf_listed`: a listed row's rank is its position in the order.
-/

namespace Hub.Sql.Locks

open Hub.Sql.Rows

/-- One statement of a transaction over rows, as far as locking and reading
go. -/
structure LockStatement where
  /-- The row the statement locks that the transaction does not hold yet. -/
  lock : Option String
  /-- The conditions the statement reads from its own snapshot. -/
  observe : List Cond
  deriving DecidableEq, Repr

/-- A transaction over rows with statement-time locks. -/
structure LockTx where
  /-- The transaction's name, for reports. -/
  name : String
  /-- Its statements, in the order they run. -/
  statements : List LockStatement
  /-- The checked batch evaluated and applied at commit. -/
  commit : List Statement
  deriving DecidableEq, Repr

/-- The abstract meaning of a transaction over rows. -/
def LockTx.toProg (tx : LockTx) : Prog String Db :=
  { stmts := tx.statements.map fun st => ⟨st.lock, fun db => holdsAll db st.observe⟩
    backed := fun db =>
      match runBatch tx.commit db with
      | .ok _ => true
      | .error _ => false
    write := fun db =>
      match runBatch tx.commit db with
      | .ok done => done
      | .error _ => db }

/-- The rank a lock order gives a row: its position in the order, or the
order's length for a row the order does not list. -/
def rankOf (order : List String) (row : String) : Nat :=
  (order.findIdx? (· == row)).getD order.length

/-- Runs a schedule of transactions over rows with statement-time locks. -/
def runRows (txs : List LockTx) (db : Db) (events : List Event) : State Db :=
  run (txs.map LockTx.toProg) (.start db) events

/-- The atomic step a row transaction stands for: every condition its
statements read holds, and its commit batch commits to the new rows. -/
theorem LockTx.toProg_atomic (tx : LockTx) (db db' : Db) :
    tx.toProg.toTxn.Atomic db db' ↔
      (∀ st, st ∈ tx.statements → holdsAll db st.observe = true) ∧
        runBatch tx.commit db = .ok db' := by
  unfold Txn.Atomic Prog.toTxn toProg
  simp only [List.all_map, List.all_eq_true, Function.comp_apply]
  cases h : runBatch tx.commit db with
  | ok done =>
    simp only [true_and, Except.ok.injEq]
    exact ⟨fun ⟨reads, eq⟩ => ⟨reads, eq.symm⟩, fun ⟨reads, eq⟩ => ⟨reads, eq.symm⟩⟩
  | error failure =>
    constructor
    · rintro ⟨_, no, _⟩
      cases no
    · rintro ⟨_, no⟩
      cases no

/-- A listed row's rank is below the rank of every unlisted row. -/
theorem rankOf_listed {order : List String} {row other : String} (listed : row ∈ order)
    (unlisted : other ∉ order) : rankOf order row < rankOf order other := by
  unfold rankOf
  have none : order.findIdx? (· == other) = none := by
    simp only [List.findIdx?_eq_none_iff]
    intro x mem
    cases same : x == other with
    | false => rfl
    | true => exact absurd ((beq_iff_eq.mp same) ▸ mem) unlisted
  cases found : order.findIdx? (· == row) with
  | none =>
    simp only [List.findIdx?_eq_none_iff] at found
    have := found row listed
    simp at this
  | some index =>
    have bound := (List.findIdx?_eq_some_iff_findIdx_eq.mp found).1
    simp only [none, Option.getD_some, Option.getD_none]
    exact bound

end Hub.Sql.Locks
