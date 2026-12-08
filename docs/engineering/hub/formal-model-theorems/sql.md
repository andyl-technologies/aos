# Formal model theorems: SQL transactions (with the transition-system foundations)

This page is part of [What is proved](README.md), which explains how to
read it. It covers `Hub.Relation`, `Hub.Machine`, `Hub.Base`, and `Hub.Sql`: what a
transition system and an exit are, and when one database transaction may be
treated as one atomic step. The central claim is that a transaction whose
every guard is backed (a compare-and-swap on a row it writes, a unique key, a
row it locks first, a guard row it shares, or a stable fact) reaches only
states the one-transaction-at-a-time model reaches, on each of the three
engines the Hub runs on. Start reading the Lean from
[`Hub.Relation`](../../../../formal/hub/Hub/Relation.lean), then
[`Hub.Sql`](../../../../formal/hub/Hub/Sql.lean),
[`Hub.Sql.Guard`](../../../../formal/hub/Hub/Sql/Guard.lean), and
[`Hub.Sql.Batch`](../../../../formal/hub/Hub/Sql/Batch.lean). Each module's
opening comment states its model, its assumptions, and what an implementer
must do.

The area has three readings of one schedule of transactions:

- **Serializable**: one transaction at a time. SQLite and a Durable Object.
- **Statement snapshot**: each statement reads a snapshot taken when it
  starts. PostgreSQL at READ COMMITTED, its default level.
- **Transaction snapshot**: every plain read of a transaction comes from one
  snapshot; locking reads see the newest committed rows. MySQL/InnoDB at
  REPEATABLE READ, its default level.

## Modules

### Foundations

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Relation` | A model is a step relation over states. `Star` is its reflexive transitive closure, and `CanReach step good s` says some run from `s` reaches a state satisfying `good`; a theorem of that shape over every reachable state says the protocol never traps itself. | `Star.invariant`: a predicate that holds in the first state and is preserved by every step holds in every reachable state; every safety theorem of the model is an instance. `Star.single`, `Star.trans`, `Star.head`: runs compose. `CanReach.now`, `CanReach.after`, `CanReach.extend`: a goal that holds now, after one step, or from a later state can be reached. |
| `Hub.Machine` | What every protocol's recipe shares: the step relation of a guarded machine (`StepOf`), the executable check built from a decidable guard (`checkWith`), the first failing reason of an ordered list of conditions (`firstFailure`), replays that skip a refused event (`traceWith`, `replay`) or stop at it (`replayFrom`), and refinement and simulation between machines (`Refines`, `RefinesMany`, `Simulates`). | `checkWith_iff`, `traceWith_reaches`, `replay_reaches`, `replayFrom_reaches`, `Refines.star`, `RefinesMany.invariant`, `Simulates.transport` |
| `Hub.Base` | The shared vocabulary: `Time` (seconds on one actor's own clock), `Version` (the counter a compare-and-swap write names), and `Map` (keyed state as a function). | `Map.empty_get`, `Map.set_same`, `Map.set_other`, `Map.erase_same`, `Map.erase_other`: what a lookup returns after a write or a delete. `Map.set_get`, `Map.erase_get`: the same read backwards, from a lookup that found something to where it came from. |

### Guards and checked batches

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Sql` | The root of the SQL area: it imports every `Hub.Sql.*` module below and carries the area's module map. | None; the root declares nothing. |
| `Hub.Sql.Guard` | The vocabulary every protocol module uses to state what holds each guard of each transition true until commit: `Backing` (`compareAndSwap`, `uniqueKey`, `lockedRow`, `sharedGuardRow`, `stableFact`, `observed`), `GuardDecl`, and the check `allBacked`, which only `observed` fails. | `allBacked_iff`: the check holds exactly when no declaration is an unprotected snapshot read. `Backing.isBacked_iff`, `Backing.isBacked_of_atCommit`: every backing but that one is backed, and a guard evaluated at commit is backed. `allBacked_append`: per-transition lists combine. `unbacked_eq_nil_iff`: the list of guards to fix is empty exactly when the check holds. |
| `Hub.Sql.Batch` | The checked batch: a fixed list of statements in one transaction, each a guard (its row count equals the asserted count) and a write, over an abstract database. Also the final-assertion form, in which every statement runs and a closing `CHECK (ok = 1)` row decides, and replay. | `Batch.run_eq_some_iff`, `Batch.run_eq_none_iff`: a batch commits exactly when every guard holds in the state its predecessors left. `Batch.commit_all_or_nothing`, `Batch.commit_unchanged`: afterwards the database is untouched or holds every write. `Batch.commit_idempotent`: a batch whose commit falsifies its own guards changes the database at most once however often it is sent. `Batch.runAsserted_eq_run`: with fresh, exact, independent marks the final-assertion form commits under the same conditions, to the same state. `Batch.gated_exact`: a claim-gated statement has an exact mark. `Batch.firstFailure_spec`: the reported failing statement is the first whose guard fails. |
| `Hub.Sql.Rows` | A concrete database small enough for a test vector: rows named by table and key with a version and a value, single-row statements (`insert`, `update`, `touch`, `delete`, `assert`), and `Tx` transactions, each given its abstract meaning. | `runBatch_eq_run`: the concrete batch commits exactly when the abstract one does, to the same rows. `runBatch_error_index`: the reported failing position is the abstract first failure. `Statement.step_ok`, `Statement.step_error`: a statement passes exactly when its abstract guard holds. |
| `Hub.Sql.RowSet` | Set-valued statements over the row database (`update`, `touch`, `delete` of every row a `Where` selects, with an asserted count) and batches that mix them with single-row statements. | `SetStatement.step_count`: a statement that passes with an asserted count affected exactly that many rows. `runOps_eq_run`, `runOps_error_index`: a mixed batch is a checked batch, so every theorem of the abstract batch applies. `commitOps_all_or_nothing`: a set statement that matched too few rows leaves none of them changed. `update_consumes`, `update_replay_refused`: an update that filters on the value it replaces matches nothing the second time, so its replay rolls back. `single_agrees`: a set update of one key agrees with the single-row update. |

### Isolation

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Sql.Isolation` | Concurrent transactions (`Txn`: locks taken at begin, guards read from a snapshot, guards evaluated at commit, a write) run as schedules of `begin`, `commit`, and `abort` under `Mode.serializable` and `Mode.statementSnapshot`; the atomic model `Serial`; and the `Discipline` under which the two agree. | `snapshot_serial`: when every ordered pair of distinct transactions is stable, shares a lock, or is fenced by a counter the other advances, every statement-snapshot run takes only atomic steps. `snapshot_invariant`: under that discipline a property every atomic step preserves holds after every statement-snapshot run. `guarded_serial`: the same for transactions built from declared guards none of which is an unprotected snapshot read. `serializable_serial`: a serializable run takes only atomic steps. `cas_at_most_one`, `latch_at_most_one`: among transactions that compare one version from the same value and advance it, or require a latch open and close it, at most one commits, under either mode. `step_abort_releases`: no lock outlives a rollback. `Txn.ofBatch_atomic`: a checked batch with no snapshot reads is one atomic step. |
| `Hub.Sql.WriteSkew` | Two worked cases: collection apply against write-ticket begin on one cache (each must see the other's row absent), with the two repairs the specification allows, and two inserts of one key. | `lockFirst_exclusive`: with apply locking the guard row before its read, no statement-snapshot schedule has a ticket and a deletion job active together. `epochCas_exclusive`: the same with ticket begin comparing and advancing the epoch. `exclusive_serial`, `writeSkew_not_serial`: no atomic run reaches both active. `uniqueKey_at_most_one`, `uniqueKey_exactly_one`: at most one insert of a key commits, and in every interleaving of two exactly one does, identically under both modes. |
| `Hub.Sql.Repeatable` | The transaction-snapshot reading: an `open` event takes the transaction's one snapshot, and guarded reads come from it unless they are locking reads. Also the three-engine classification of a declared guard (`Engine`, `Portable`, `soundOn`, `portable`). | `locking_eq_snapshot`: when every guarded read is a locking read, a transaction-snapshot run is the statement-snapshot run of the same schedule. `serial`, `invariant`: when each ordered pair is stable, fenced by a counter, or shares a lock and the first reads with a locking read, every run takes only atomic steps and atomic-step invariants carry over. `cas_at_most_one`, `latch_at_most_one`, `uniqueKey_at_most_one`: the commit-time recipes exclude with plain reads and snapshots opened at any time. `epochCas_exclusive`: compare-and-advance keeps apply and ticket begin exclusive with plain reads. `lockFirst_exclusive`: lock first does so when the guarded reads are locking reads. `portable_iff`, `portable_allBacked`, `portable_of_commitTime`: the three-engine check, which implies the statement-snapshot check and which compare-and-swap and unique-key guards pass unconditionally. |

### Row locks, lock order, and deadlock

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Sql.Locks` | Row locks taken by the statement that names the row and held until the transaction ends: transactions as statement lists (`Prog`), events `advance`, `commit`, `abort`, and `detect`, the wait-for relation, the deadlock detector and its victim, `Ordered` (locks taken in increasing rank), and `LockFirst` (every first statement locks one common row). | `ordered_no_cycle`: with one lock order no state, reachable or not, has a cycle of waits. `ordered_detect_idle`: the detector then never rolls anything back. `rollback_keeps_db`, `rollback_releases`: an abort, a failed commit, and the detector's rollback write nothing and hold nothing. `run_serial_writes`: the database changes only by whole committed writes. `retry_commits_once`: a latch-guarded transaction commits at most once across any number of rollbacks and retries, a retry after its own commit included. `locks_exclusive`: no row is held by two transactions. `lockFirst_serial`: lock-first transactions with statement-time locks take only atomic steps. |
| `Hub.Sql.LockOrder` | The Hub's lock order `Hub.Sql.Locks.Order.hubRank` (the organization's usage row, then the cache's or registry's state row, then the rows that row guards in key order) and the transaction shapes checked against it: apply as specified, ticket begin, a quota-charged write, and apply as the code shapes it. | `hubRank_guard_order`, `hubRank_injective`: the order is as stated and total. `shaped_ordered`: the three specified shapes follow it. `shaped_no_cycle`, `shaped_detect_idle`: any number of them never deadlock. `shaped_lockFirst`, `lockFirst_exclusive`: with the state row locked by the first statement of both parties, no schedule with statement-time locks, waits, rollbacks, and retries has a ticket and a deletion job active together. |
| `Hub.Sql.LockRows` | The lock model over the concrete row database (`LockTx`, a lock order as a list of row names), so a schedule with waits, a deadlock, a victim, and a retry can be a test vector. | `LockTx.toProg_atomic`: the atomic step a row transaction stands for is that every read condition holds and the commit batch commits. `rankOf_listed`: a listed row ranks below every unlisted row. |

## Exits

The area states progress without `CanReach`: the theorems below hold in every
state of the lock model, not only the reachable ones. No theorem of the area
uses a fairness hypothesis or a time bound, so no row is marked Fair or
Timed. That a particular waiting transaction eventually proceeds under a fair
scheduler is not proved.

| Theorem | Module | Statement |
| --- | --- | --- |
| `ordered_waiter_has_runner` | `Hub.Sql.Locks` | Exit. With one lock order, a transaction that waits is waiting, directly or through other waiters, for a transaction that is not waiting: one whose next statement or commit goes through. |
| `advance_runs` | `Hub.Sql.Locks` | Exit. A transaction that has a next statement and is not waiting runs it. |
| `rollback_releases` | `Hub.Sql.Locks` | Exit. A rolled-back transaction holds no lock, so a wait on it ends. |
| `step_abort_releases` | `Hub.Sql.Isolation` | Exit. After `abort` the transaction is not in flight and the database is unchanged, so a transaction waiting on its lock can begin. |

## Counterexamples

| Theorem | Module | Statement |
| --- | --- | --- |
| `writeSkew_reached` | `Hub.Sql.WriteSkew` | Apply reads "no ticket" from a snapshot and only then compares the epoch; ticket begin locks the guard row without advancing the epoch. Under statement snapshots the schedule begin apply, begin ticket, commit ticket, commit apply ends with a ticket and a deletion job both active. |
| `writeSkew_serializable` | `Hub.Sql.WriteSkew` | The same schedule under the serializable reading commits the ticket and rolls apply back, so the two readings differ on it. |
| `claimFirst_writeSkew` | `Hub.Sql.LockOrder` | Apply as the code shapes it (claim insert and absence read first, state row second) against ticket begin, with statement-time locks: both commit and a ticket and a deletion job are active together. Nothing waited and no deadlock occurred. |
| `claimFirst_out_of_order` | `Hub.Sql.LockOrder` | That shape takes a guarded row before the state row, so it does not follow the lock order and the no-deadlock theorem does not cover it. |
| `opposite_orders_deadlock` | `Hub.Sql.LockOrder` | Two transactions take the usage row and the state row in opposite orders: each holds one and waits for the other, and both are on a cycle. Only the detector ends it; it rolls one back, the other commits, the victim's retry commits, and each write is applied once. |
| `opposite_orders_not_ordered` | `Hub.Sql.LockOrder` | The deadlocking pair does not follow the lock order. |
| `lockFirst_stale_view` | `Hub.Sql.Repeatable` | Lock first, but with a plain read from a snapshot opened before the lock was acquired: under the transaction snapshot the ticket committed in between is invisible and a ticket and a deletion job are both active. The same schedule with a locking read, under statement snapshots, and under the serializable reading rolls apply back. |
