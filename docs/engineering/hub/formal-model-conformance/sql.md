# Conformance: SQL transactions

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

### SQL-1 Collection apply and ticket begin share no backed exclusion

- **Requires.** One of two repairs. Either the collection apply locks the
  cache's collection-state row in its first statement, before the statement
  that reads "no active ticket"; or ticket begin compares the epoch it read
  and advances it in the transaction that inserts the ticket. The cache
  protocol adopts the first; see
  [CACHE-1](cache.md#cache-1-apply-and-ticket-begin-the-cache-adopts-lock-first).
  On an engine with a transaction snapshot the first repair also needs the
  absence read to be a locking read
  ([SQL-7](#sql-7-on-mysql-a-lock-first-guard-must-be-read-by-a-locking-read));
  the second holds there with plain reads.
- **Code today.** Apply's first statement inserts into
  `cache_gc_apply_claims` with `NOT EXISTS` over `cache_write_tickets`
  (`crates/hub/aos-hub-db/src/db/gc_topology.rs:7072-7137`); its second
  compares and advances `cache_gc_state.epoch` (`:7306-7316`). The absence
  read precedes the first statement that locks the state row. Ticket begin
  runs `UPDATE cache_gc_state SET epoch = epoch` (`:1234-1239`), which locks
  the row and does not advance the epoch, then inserts the ticket with
  `NOT EXISTS` over active deletion jobs (`:1240-1293`). The checked-batch
  path sets no isolation level
  (`crates/hub/aos-hub-db/src/backend/sqlx.rs:866-875`).
  `docs/engineering/hub/retention-and-gc.md` ("Portable cache epoch") lists
  the creation of an object-mutation fence among the mutations that advance
  the epoch; if a write ticket is such a fence, that page already asks for
  the second repair and ticket begin does not follow it.
- **Status.** confirmed. One isolation setting reported in
  `postgres_snapshot.rs` was not opened.
- **Consequence.** Under PostgreSQL READ COMMITTED: apply reads "no ticket";
  ticket begin locks, reads "no job", inserts, commits; apply then finds the
  epoch unchanged and commits deletion jobs. One key has an active ticket and
  an active deletion job. Not reachable on SQLite or a Durable Object, which
  run one transaction at a time.
- **Support.** `writeSkew_reached`, `writeSkew_not_serial`,
  `claimFirst_writeSkew`; repairs `Hub.Sql.WriteSkew.lockFirst_exclusive`,
  `Hub.Sql.Locks.Order.lockFirst_exclusive`, `epochCas_exclusive`; vectors
  `sql-isolation/write-skew-apply-vs-ticket`, `sql-isolation/lock-first-*`,
  `sql-isolation/epoch-cas-*`, `sql-locks/claim-first-write-skew`,
  `sql-locks/lock-first-*`.
- **Kind.** correctness.

### SQL-2 A lock backs a cross-row guard only if it precedes the read

- **Requires.** Where a guard is backed by a row lock, the locking statement
  comes before every statement that reads the protected facts, in both
  parties. For the guard row two parties share, it is the first statement of
  the batch in both: that is the shape the model proves atomic when locks are
  taken statement by statement. Where the guard is backed by compare-and-swap
  on a shared row, statement order does not matter, but every conflicting
  party advances the version.
- **Code today.** `CheckedStatement::row_lock` and `point_lock` provide the
  lock (`crates/hub/aos-hub-db/src/backend/mod.rs:216-259`); nothing enforces
  its position in the batch.
- **Status.** confirmed.
- **Consequence.** A lock taken after the read gives no exclusion. SQL-1 is
  an instance. A lock that precedes the read but follows other lock-taking
  statements is exclusive from the read on, but no theorem covers it.
- **Support.** `snapshot_serial`, `lockFirst_serial`, `writeSkew_reached`,
  `claimFirst_writeSkew`; vectors `sql-locks/lock-first-*`,
  `sql-locks/claim-first-write-skew`.
- **Kind.** correctness.

### SQL-3 Other absence reads on another table

- **Requires.** Every guard of every transaction is declared with what backs
  it, and none is an unprotected snapshot read (`allBacked`).
- **Code today.** Further anti-join guards are reported without a backing
  unique key: route URL reservation across key versions, placement prefix
  overlap, one enabled OCI route per registry, `network_policy_defaults`,
  release-tag "expected absent", and the OCI collection's registry lock
  against a push. See also
  [OCI-1](oci.md#oci-1-the-lock-and-fence-are-tested-by-reads-of-other-tables),
  [PUB-A2](publication.md#pub-a2-no-write-in-flight-is-an-unbacked-absence-read),
  and CTL-11 in [control.md](control.md).
- **Status.** reported. None was opened for this area; the pages that own
  them carry their own status.
- **Consequence.** Each is the write-skew shape of SQL-1 if two transactions
  can pass their checks concurrently.
- **Support.** `guarded_serial`, `allBacked_iff`.
- **Kind.** correctness.

### SQL-4 Unchecked statements rely on the final assertion alone

- **Requires.** A multi-row guarded batch uses per-statement row counts and
  the final assertion together. The two are equivalent only when the
  assertion's traces are fresh, exact, and independent.
- **Code today.** The Durable Object backend checks row counts and rolls back
  on a mismatch (`crates/hub/aos-hub-worker/src/sqldobackend.rs:721-753`).
  The collection apply batch ends with an assertion row
  (`crates/hub/aos-hub-db/src/db/gc_topology.rs:7556-7600`, `CHECK(ok = 1)`
  at `crates/hub/aos-hub-db/src/db/schema.sql:3320`). One statement in that
  batch is `.unchecked()` (`gc_topology.rs:7545-7555`, the placement update),
  so the assertion is its only check.
- **Status.** confirmed. Whether each real assertion meets the three
  conditions was not examined.
- **Consequence.** If an assertion attributes a row to the wrong claim, a
  statement that matched nothing commits unnoticed.
- **Support.** `Batch.runAsserted_eq_run`, `Batch.gated_exact`; vectors
  `sql-batch/final-assertion-*`,
  `sql-batch/unchecked-zero-row-statement-commits`.
- **Kind.** correctness.

### SQL-5 The assertion table's key stops a replayed batch

- **Requires.** Every assertion table has a primary key on the claim, because
  in the final-assertion form a replayed batch is stopped only by that key.
- **Code today.** `cache_gc_plan_build_assertions` has
  `PRIMARY KEY(cache_id, plan_id)`
  (`crates/hub/aos-hub-db/src/db/schema.sql:3314-3322`).
- **Status.** confirmed for that table. The other assertion tables were not
  checked.
- **Consequence.** An assertion table without the key lets a replay re-run
  later statements whose gates still hold.
- **Support.** `Batch.commit_idempotent`; vector
  `sql-batch/final-assertion-replay-refused`.
- **Kind.** correctness.

### SQL-6 Collection apply takes a guarded row before the state row

- **Requires.** Every batch takes its row locks in one order (`hubRank`): the
  organization's usage row, then the cache's or registry's state row, then
  the rows that state row guards (claims, tickets, jobs, objects) in key
  order. A batch that needs the state row names it in its first statement.
- **Code today.** Apply's first statement inserts the claim row and its
  second updates `cache_gc_state` (the statements cited in SQL-1): a guarded
  row before the state row. The lock orders of the other batches were not
  surveyed. Usage row before state row is the order the design states; it
  was not checked against the code.
- **Status.** confirmed for the apply batch; reported for every other batch.
- **Consequence.** A batch outside the order is outside the no-deadlock
  theorem. The claim-first apply does not itself deadlock against ticket
  begin, because the claim key is private to the plan; its harm is the write
  skew of SQL-1, and the lock-first repair removes both. Two batches that
  take the usage row and the state row in opposite orders deadlock, and only
  the engine's detector and the retry end it.
- **Support.** `ordered_no_cycle`, `shaped_no_cycle`, `shaped_detect_idle`,
  `claimFirst_out_of_order`, `opposite_orders_deadlock`; vectors
  `sql-locks/opposite-orders-deadlock`,
  `sql-locks/ordered-transactions-wait-then-commit`,
  `sql-locks/claim-first-write-skew`.
- **Kind.** design change.

### SQL-7 On MySQL a lock-first guard must be read by a locking read

- **Requires.** On an engine with a transaction snapshot (MySQL/InnoDB
  REPEATABLE READ), a guard backed by a locked row, or by a guard row shared
  by lock, reads the guarded facts with a locking read, and its transaction
  issues no plain read and opens no consistent snapshot before the lock. A
  guard backed by compare-and-swap, a unique key, a stable fact, or a guard
  row shared by advancing its version needs nothing more. Each guard records
  the two deciding facts in a `Portable` declaration, and a module claims all
  three engines by `portable`.
- **Code today.** Not examined for MySQL: which isolation level the MySQL
  path sets and how its guarded reads are written were not read. By the
  engine's documentation, InnoDB reads made on behalf of `INSERT ... SELECT`
  and of subqueries in `UPDATE` and `DELETE` are locking reads at REPEATABLE
  READ, which would make the Hub's anti-join guards locking reads there; that
  is an engine fact to verify against the deployed version.
- **Status.** reported. No MySQL code was opened.
- **Consequence.** With a plain read, a transaction that opened its snapshot
  and then waited for the guard-row lock reads a snapshot older than the
  lock. The lock-first repair of SQL-1 then admits the same end state as the
  write skew: a ticket and a deletion job active together. The
  compare-and-advance repair is unaffected.
- **Support.** `lockFirst_stale_view`, `locking_eq_snapshot`,
  `Hub.Sql.Repeatable.serial`, `Hub.Sql.Repeatable.lockFirst_exclusive`,
  `Hub.Sql.Repeatable.epochCas_exclusive`, `portable_iff`; vectors
  `sql-repeatable/lock-first-plain-read-stale-snapshot`,
  `sql-repeatable/lock-first-locking-read-is-safe`,
  `sql-repeatable/epoch-cas-plain-read-is-safe`,
  `sql-portable/lock-first-plain-read-not-portable`,
  `sql-portable/locked-row-needs-locking-read`.
- **Kind.** correctness.

### SQL-8 Set-valued statements are not known to assert an exact count

- **Requires.** Every set-valued statement that carries a precondition
  asserts the exact number of rows it must affect. One that can be retried
  filters on the value it replaces, or on the claim its batch wrote, so that
  its replay matches nothing.
- **Code today.** `CheckedStatement` carries an expected row count
  (`crates/hub/aos-hub-db/src/backend/mod.rs`). Which set-valued statements
  leave it unset was not surveyed, beyond the one `.unchecked()` placement
  update of SQL-4 (`crates/hub/aos-hub-db/src/db/gc_topology.rs:7545-7555`).
- **Status.** reported. Only the statement named was read.
- **Consequence.** A set-valued statement with no asserted count can match
  nothing and its batch still commits. An assertion of "at least one row"
  does not see a row that joined the set between planning and execution.
- **Support.** `SetStatement.step_count`, `commitOps_all_or_nothing`,
  `update_replay_refused`; vectors
  `sql-set-batch/unchecked-set-statement-matches-nothing-commits`,
  `sql-set-batch/row-joined-set-refused`,
  `sql-set-batch/replay-of-set-update-refused`.
- **Kind.** correctness.

Already conforming: PostgreSQL checked batches retry only on deadlock
(`40P01`), at most twice, after an acknowledged rollback
(`crates/hub/aos-hub-db/src/backend/sqlx.rs:866-906`, confirmed). The retry
is harmless: a victim's rollback leaves nothing behind (`rollback_keeps_db`),
and a batch led by a guard its own commit falsifies commits at most once
however often it is retried (`retry_commits_once`). Under the lock order of
SQL-6 the retry path is never taken (`ordered_detect_idle`); it stays as the
defence for a batch that breaks the order. The same rule applies to MySQL's
deadlock error 1213. Serialization failures (`40001`) are not handled and do
not arise at READ COMMITTED; the specification makes no decision for a
deployment that raises the isolation level.
