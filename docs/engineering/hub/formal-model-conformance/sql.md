# Conformance: SQL transactions

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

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
- **Consequence.** A lock taken after the read gives no exclusion (the former
  `SQL-1` shape). A lock that precedes the read but follows other lock-taking
  statements is exclusive from the read on, but no theorem covers it.
- **Support.** `snapshot_serial`, `lockFirst_serial`, `writeSkew_reached`,
  `claimFirst_writeSkew`; vectors `sql-locks/lock-first-*`,
  `sql-locks/claim-first-write-skew`.
- **Kind.** correctness.

### SQL-3 Remaining absence reads on other tables

- **Requires.** Every guard of every transaction is declared with what backs
  it, and none is an unprotected snapshot read (`allBacked`).
- **Code today.** Lock-first serialization now backs `delete_surface_placement`
  (locking the owning surface before `SOLE_LIVE_COPY_DRAIN_GUARD`,
  `crates/hub/aos-hub-db/src/db/queries/topology/placements_mutations_apply_snapshot_from_placement.rs:1547`),
  `create_surface_placement` (locking existing `oci_registry_state` before
  checking `oci_gc_registry_locks`), and `begin_oci_upload_session` /
  `begin_oci_publication_session` (locking `org_usage` then
  `oci_registry_state`), and cache write-authority/ticket admission (`PUB-A2`,
  now conforming in [publication.md](publication.md#already-conforming),
  locking `cache_gc_state` in `hubRank` order). Unbacked anti-join guards
  remain on cross-keyring URL reservations
  ([CTL-11](control.md#ctl-11-url-uniqueness-across-distinct-endpoints-and-keyrings-remains-an-anti-join))
  and OCI lock/fence subqueries
  ([OCI-1](oci.md#oci-1-the-lock-and-fence-remain-separate-tables-from-oci_registry_state)),
  and no `allBacked` guard inventory covers every remaining batch.
- **Status.** confirmed for the cited paths; reported for unsurveyed batches.
- **Consequence.** Each remaining unbacked anti-join has the write-skew shape
  if two transactions can pass their checks concurrently.
- **Support.** `guarded_serial`, `allBacked_iff`.
- **Kind.** correctness.

### SQL-4 Unchecked statements rely on the final assertion alone

- **Requires.** A multi-row guarded batch uses per-statement row counts and
  the final assertion together. The two are equivalent only when the
  assertion's traces are fresh, exact, and independent.
- **Code today.** The Durable Object backend checks row counts and rolls back
  on a mismatch (`crates/hub/aos-hub-worker/src/sqldobackend.rs:721-753`).
  The collection apply batch ends with an assertion row
  (`crates/hub/aos-hub-db/src/db/gc_topology/plans.rs:2206-2250`, `CHECK(ok = 1)`
  at `crates/hub/aos-hub-db/src/db/schema.sql:3320`). One statement in that
  batch is `.unchecked()` (`crates/hub/aos-hub-db/src/db/gc_topology/plans.rs:2194-2204`, the placement update),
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

### SQL-6 Lock ordering across remaining batches is unsurveyed

- **Requires.** Every batch takes its row locks in one order (`hubRank`): the
  organization's usage row, then the cache's or registry's state row, then
  the rows that state row guards (claims, tickets, jobs, objects) in key
  order. A batch that needs the state row names it in its first statement.
- **Code today.** `hubRank` lock ordering is now enforced on
  `cache_gc_plan_apply_prefix_statements`
  (`crates/hub/aos-hub-db/src/db/gc_topology/plans.rs`),
  `succeed_cache_gc_deletion_job` (`org_usage` before guarded deletion rows,
  `crates/hub/aos-hub-db/src/db/gc_topology/deletion_jobs.rs:155`), and
  `begin_oci_upload_session` / `begin_oci_publication_session` (`org_usage`
  before `oci_registry_state` before guarded rows,
  `crates/hub/aos-hub-db/src/db/oci_upload.rs`, `oci_publication.rs`), and
  cache write-authority mutations / `begin_cache_proxy_write_tickets`
  (`cache_gc_state` before `surface_write_authorities` / `cache_write_tickets`,
  `coordination_mutations.rs`, `cache_upload_tickets_batch.rs:173`). The
  lock orders of the remaining batches across `crates/hub/aos-hub-db/src/db/`
  have not been surveyed.
- **Status.** confirmed for the four fixed batches; reported for remaining
  batches.
- **Consequence.** Any unsurveyed batch outside the order sits outside the
  no-deadlock theorem; two batches that take the usage row and the state row
  in opposite orders deadlock, and only the engine's detector and the retry
  end it.
- **Support.** `ordered_no_cycle`, `shaped_no_cycle`, `shaped_detect_idle`,
  `claimFirst_out_of_order`, `opposite_orders_deadlock`; vectors
  `sql-locks/opposite-orders-deadlock`,
  `sql-locks/ordered-transactions-wait-then-commit`,
  `sql-locks/claim-first-write-skew`.
- **Kind.** design change.

### SQL-8 Set-valued statements are not known to assert an exact count

- **Requires.** Every set-valued statement that carries a precondition
  asserts the exact number of rows it must affect. One that can be retried
  filters on the value it replaces, or on the claim its batch wrote, so that
  its replay matches nothing.
- **Code today.** `CheckedStatement` carries an expected row count
  (`crates/hub/aos-hub-db/src/backend/mod.rs`). Which set-valued statements
  leave it unset was not surveyed, beyond the one `.unchecked()` placement
  update of SQL-4 (`crates/hub/aos-hub-db/src/db/gc_topology/plans.rs:2194-2204`).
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

## Conforming

- **Collection apply lock-first exclusion on PostgreSQL and MySQL (formerly
  `SQL-1` and `SQL-7`).** `cache_gc_plan_apply_prefix_statements`
  (`crates/hub/aos-hub-db/src/db/gc_topology/plans.rs`, confirmed) locks and
  advances `cache_gc_state` in the first statement of the apply batch, before
  inserting into `cache_gc_apply_claims` with `NOT EXISTS` over
  `cache_write_tickets`, serializing apply against `begin_cache_write_ticket`
  (`Hub.Sql.WriteSkew.lockFirst_exclusive`,
  `Hub.Sql.Locks.Order.lockFirst_exclusive`). Every pooled MySQL connection
  executes `SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED` in
  `after_connect` and retries server-confirmed `ER_LOCK_DEADLOCK` (`1213`)
  after rollback (`crates/hub/aos-hub-db/src/backend/sqlx.rs:84`, `:88`,
  `:1449-1501`, confirmed), matching PostgreSQL `READ COMMITTED`
  statement-snapshot semantics.
- **PostgreSQL deadlock retry.** Checked batches retry only on deadlock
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
