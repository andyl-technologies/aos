import Hub.Sql.Batch
import Hub.Sql.Guard
import Hub.Sql.Isolation
import Hub.Sql.Locks
import Hub.Sql.WriteSkew
import Hub.Sql.LockOrder
import Hub.Sql.Rows
import Hub.Sql.RowSet
import Hub.Sql.LockRows
import Hub.Sql.Repeatable

/-!
# Checked batches, guard backings, and SQL isolation

Every Hub mutation reaches the database as a checked batch: a fixed list of
statements in one transaction, each optionally asserting the exact number of
rows it affected. This area states what makes those batches atomic on SQLite,
PostgreSQL (statement snapshots), and MySQL/InnoDB (`REPEATABLE READ`), why
a global lock order rules out deadlocks, and instantiates the model over a
concrete row database for test vectors.

* `Hub.Sql.Batch`: checked batches over an abstract database, row-count
  assertions, and final assertion rows.
* `Hub.Sql.Guard`: the vocabulary of guard backings (`compareAndSwap`,
  `uniqueKey`, `lockedRow`, `sharedGuardRow`, `stableFact`, `observed`).
* `Hub.Sql.Isolation`: concurrent transactions under serializable execution
  and statement-snapshot isolation, and when the atomic reading holds.
* `Hub.Sql.Locks`: statement-time row locks, deadlock cycles, victim
  rollback and retry, and the global lock-order theorem.
* `Hub.Sql.WriteSkew`: worked schedules between collection and upload, and
  between two inserts of one key, with the repaired locking shapes.
* `Hub.Sql.LockOrder`: the Hub's global lock order (`orgUsage`, `state`,
  guarded keys) checked against the transaction shapes of `Hub.Sql.WriteSkew`.
* `Hub.Sql.Rows`: a concrete row database (`insert`, `update`, `touch`,
  `delete`, `assert`) proved to be an instance of `Hub.Sql.Isolation`.
* `Hub.Sql.RowSet`: set-valued statements in the concrete row database and
  checked row-count assertions on filtered sets.
* `Hub.Sql.LockRows`: statement-time locks instantiated over the concrete
  row database of `Hub.Sql.Rows`.
* `Hub.Sql.Repeatable`: transaction-snapshot (`REPEATABLE READ`) isolation,
  which guard backings carry over, and the counterexample for one that does
  not.
-/
