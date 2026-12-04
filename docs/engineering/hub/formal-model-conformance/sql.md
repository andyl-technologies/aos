# Conformance: SQL transactions

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

### SQL-1 Collection apply and ticket begin share no backed exclusion

- **Requires.** One of two repairs. Either the collection apply locks the
  cache's collection-state row as its first statement, before the statement
  that reads "no active ticket"; or ticket begin compares the epoch it read
  and advances it in the transaction that inserts the ticket. The cache
  protocol adopts the first; see
  [CACHE-1](cache.md#cache-1-apply-and-ticket-begin-the-cache-adopts-lock-first).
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
- **Status.** confirmed. One isolation setting reported in
  `postgres_snapshot.rs` was not opened.
- **Consequence.** Under PostgreSQL READ COMMITTED: apply reads "no ticket";
  ticket begin locks, reads "no job", inserts, commits; apply then finds the
  epoch unchanged and commits deletion jobs. One key has an active ticket and
  an active deletion job. Not reachable on SQLite or a Durable Object, which
  run one transaction at a time.
- **Support.** `writeSkew_reached`, `writeSkew_not_serial`;
  `lockFirst_exclusive`, `epochCas_exclusive`; vectors
  `sql-isolation/write-skew-apply-vs-ticket`, `lock-first-*`, `epoch-cas-*`.
- **Kind.** correctness.

### SQL-2 A lock backs a cross-row guard only if it precedes the read

- **Requires.** Where a guard is backed by a row lock, the locking statement
  comes before every statement that reads the protected facts, in both
  parties. Where it is backed by compare-and-swap on a shared row, every
  conflicting party advances the version.
- **Code today.** `CheckedStatement::row_lock` and `point_lock` provide the
  lock (`crates/hub/aos-hub-db/src/backend/mod.rs:216-259`); nothing enforces
  its position in the batch.
- **Status.** confirmed.
- **Consequence.** A lock taken after the read gives no exclusion. SQL-1 is
  an instance.
- **Support.** `snapshot_serial`, `writeSkew_reached`.
- **Kind.** correctness.

### SQL-3 Other absence reads on another table

- **Requires.** Every guard of every transaction is declared with what backs
  it, and none is an unprotected snapshot read (`allBacked`).
- **Code today.** Further anti-join guards are reported without a backing
  unique key: route URL reservation across key versions, placement prefix
  overlap, one enabled OCI route per registry, `network_policy_defaults`,
  release-tag "expected absent". See also [OCI-1](oci.md#oci-1-the-lock-and-fence-are-tested-by-reads-of-other-tables),
  [PUB-A2](publication.md#pub-a2-no-write-in-flight-is-an-unbacked-absence-read), and
  [CTL-11](control.md#smaller-control-plane-items).
- **Status.** reported. None was opened.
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
  batch is `.unchecked()` (`gc_topology.rs:7545-7555`), so the assertion is
  its only check.
- **Status.** confirmed. Whether each real assertion meets the three
  conditions was not examined.
- **Consequence.** If an assertion attributes a row to the wrong claim, a
  statement that matched nothing commits unnoticed.
- **Support.** `Batch.runAsserted_eq_run`, `Batch.gated_exact`; vectors
  `sql-batch/final-assertion-*`, `unchecked-zero-row-statement-commits`.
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

Already conforming: PostgreSQL checked batches retry only on deadlock, after
an acknowledged rollback (`crates/hub/aos-hub-db/src/backend/sqlx.rs:866-906`,
confirmed).
