# Conformance: lifecycle

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

Paths are abbreviated after their first use: `hub-db/` is
`crates/hub/aos-hub-db/src/`, `hub-native/` is
`crates/hub/aos-hub-native/src/`, `hub-worker/` is
`crates/hub/aos-hub-worker/src/`, and `hybrid/` is
`docs/engineering/hub/hybrid/`.

## Schema and rolling upgrade

### LIFE-1 Schema admission is by exact identity

- **Requires.** The stored identity is a lineage only. A binary adopts any
  database of its lineage whose generation it can still migrate from and
  whose minimum serving generation it meets, then migrates forward.
- **Code today.** `admit_serving` requires the stored identity to equal
  `SCHEMA_IDENTITY`
  (`crates/hub/aos-hub-db/src/backend/schema_lineage.rs:66-84`), which embeds
  the generation (`crates/hub/aos-hub-db/src/db/mod.rs:592`,
  `aos-hub/canonical-serving/29`, covering 29 migrations including generation
  28 inline objects and generation 29 package assessments); earlier binaries
  used other values (`hub-db/db/mod.rs:2125-2139`). The migrator stamps the
  identity only on fresh initialization and never on a forward upgrade
  (`hub-db/backend/sqlx/schema_migration.rs:36-76`,
  `hub-db/backend/sqlx/schema_migration/mysql.rs:101-125`). The design page
  says the database "applies every script beyond the recorded
  `schema_version`" (`docs/engineering/hub/runtime.md:52-56`).
- **Status.** confirmed. Not checked against the history of real deployments;
  an out-of-band identity rewrite would change the consequence.
- **Consequence.** A database initialized by an earlier binary is refused by
  the current one, and the forward-migration branch is unreachable for any
  database a release created itself.
- **Support.** `legacy_strands`, `legacy_forward_dead`;
  `lineage_adopts_older`, `upgrade_reachable`; vector
  `schema-admit/created-by-earlier-release-adopted`.
- **Kind.** lifetime.

### LIFE-2 Any newer generation is refused

- **Requires.** The schema row carries the minimum binary generation that may
  serve it. An older binary keeps serving and may start against a newer
  generation until a contracting script raises that minimum past it.
- **Code today.** Admission refuses any recorded version above the binary's
  script count (`hub-db/backend/schema_lineage.rs:79-82`).
- **Status.** confirmed.
- **Consequence.** The first upgraded replica to migrate makes every older
  replica unable to restart, so a rolling upgrade has no safe mixed-version
  instant.
- **Support.** `registered_never_excluded`, `adjacent_start_unblocked`,
  `upgrade_within_window`; vectors
  `schema-admit/older-binary-serves-expanded-schema`,
  `schema-admit/downgrade-refused`.
- **Kind.** lifetime.

### LIFE-3 Nothing enforces the two-phase migration rule

- **Requires.** The start of a script refuses a script the binary being
  replaced does not tolerate, and refuses a script that would exclude a
  registered replica. Replicas hold durable registration rows, and the start
  of a script and a registration serialize on the schema row's lock.
- **Code today.** No registration and no classification of scripts were
  found in `schema_lineage.rs` or `schema_migration.rs`.
- **Status.** reported.
- **Consequence.** A contracting script can be applied while a replica that
  cannot serve the result is running.
- **Support.** `registered_never_excluded`, `adjacent_start_unblocked`;
  vector `schema-admit/contract-waits-for-registered-replica`.
- **Kind.** design change.

### LIFE-4 The schema is checked only at startup

- **Requires.** Every transaction commits only if the schema row still serves
  its binary, and each replica re-checks the row and its registration at most
  every 30 seconds and before each background-loop iteration, and stops
  serving when the check fails.
- **Code today.** `admit_serving`
  (`hub-db/backend/schema_lineage.rs:66-84`) is called only from the
  migrators (`schema_migration/postgres.rs:93,116`,
  `schema_migration/mysql.rs:162,200`, SQLite at `schema_lineage.rs:126`,
  the Worker at `hub-worker/sqldobackend.rs:410-418`). The native service
  opens the database once (`hub-native/main.rs:1401-1402`), the Worker
  memoises `ensure_migrated` (`hub-worker/lib.rs:3521-3530`),
  `Database::require_schema_identity` (`lifecycle_helpers.rs:7-23`) has no
  caller, and `/healthz` only pings (`server.rs:1000-1028`). There is no
  periodic check and no per-transaction guard.
- **Status.** confirmed (by a search of every caller).
- **Consequence.** After a contracting migration, a replica whose binary is
  below the schema's minimum keeps committing.
- **Support.** `commits_in_range`, `work_is_fresh`; counterexamples
  `excluded_replica_still_serving`, `unguarded_commit_out_of_range`; vectors
  `schema-admit/excluded-replica-fails-closed`,
  `schema-admit/stale-check-refuses-work`,
  `schema-admit/unguarded-commit-out-of-range`.
- **Kind.** correctness. The 30 second interval is a proposal; no such
  constant exists in the code.

### LIFE-5 A crash inside a migration script leaves no mark

- **Requires.** A per-script ledger on every engine: mark the script
  started, apply replay-safe statements, record the generation. Fresh
  initialization creates the row first and then migrates, so a crash during
  initialization resumes. On an engine whose schema statements commit one at
  a time the ledger is per statement
  ([LIFE-23](#life-23-an-interrupted-mysql-initialization-cannot-be-resumed)).
- **Code today.** MySQL takes `GET_LOCK(?,30)`
  (`hub-db/backend/sqlx/schema_migration/mysql.rs:26-41`), has no wrapping
  transaction, advances the version after each forward script (`:74-88`),
  and stamps a fresh initialization only at the end (`:89-91`). SQLite uses
  one transaction (`hub-db/backend/sqlx/schema_migration.rs:29-86`).
  PostgreSQL uses one transaction under `pg_advisory_xact_lock` and stamps
  identity and version at the end (`schema_migration/postgres.rs:18-85`).
- **Status.** confirmed for MySQL, SQLite, and PostgreSQL.
- **Consequence.** On MySQL a crash between scripts resumes, but a crash
  inside a script leaves it partly applied with no mark, and a crash during
  initialization leaves a non-empty schema with no version row, which
  admission refuses.
- **Support.** `finish_applies_whole_script`, `drain`,
  `initialize_reachable`; counterexample `unsafe_replay_applies_twice`;
  vectors `schema-admit/crash-mid-script-resumes`,
  `schema-admit/unsafe-replay-applies-twice`.
- **Kind.** lifetime. It adds a requirement on every script: each statement
  is replay-safe.

### LIFE-23 An interrupted MySQL initialization cannot be resumed

- **Requires.** On an engine whose schema statements commit one at a time
  and cannot be rolled back, the migrator creates the ledger table first
  (`CREATE TABLE IF NOT EXISTS`), inserts the ledger row at the baseline
  before any script, and then probes, executes if absent, and records each
  statement. Every statement comes with a test for its effect. Admission
  treats "ledger table and no row" as an initialization in progress.
- **Code today.** A fresh MySQL initialization stamps the version only after
  every script (`hub-db/backend/sqlx/schema_migration/mysql.rs:89-91`), and
  an interrupted one is answered with `RESET_REQUIRED`
  (`:164-174`, `:191-199`).
- **Status.** confirmed.
- **Consequence.** A crash after the first statement of a MySQL
  initialization leaves a database that admission refuses and no migrator
  can finish; the only way forward is to reset it.
- **Support.** `resumes_from_any_crash`, `statements_apply_once`,
  `pruning_keeps_ledger`; counterexamples `unprobed_resume_applies_twice`,
  `Legacy.interrupted_initialization_strands`; vectors
  `schema-ledger/crash-during-initialization-resumes`,
  `schema-ledger/crash-between-execute-and-record-resumes`,
  `schema-ledger/crash-between-execute-and-record-reapplies-without-probe`.
- **Kind.** lifetime. It replaces the replay-safety requirement of LIFE-5 for
  such an engine with a requirement that each statement states a test for
  its effect.

### LIFE-20 A registration has no timed end

- **Requires.** A registration ends in two distinct ways. Eviction marks the
  row and stops renewals and never deletes it; the row keeps counting
  against the minimum serving generation until it lapses on the registry's
  clock, a lifetime after its last renewal. A replica begins work only while
  its own clock reads earlier than its last acknowledged heartbeat's send
  time plus the lifetime minus a margin of at least twice the skew bound.
  The start of a contracting script reads the timed registration rows,
  evicted or not, and the schema row's minimum is the only value a commit
  compares.
- **Code today.** No registration rows exist (see LIFE-3), so there is no
  heartbeat, eviction, or lapse.
- **Status.** reported.
- **Consequence.** With registrations added but eviction implemented as a
  delete, the minimum serving generation can pass a replica that still
  believes it is registered and is still beginning work.
- **Support.** `lapsed_replica_stopped`, `begin_supported`,
  `renewed_in_time`, `row_can_lapse`, `schema_guard_implies_floor`,
  `start_excludes_only_stopped`; counterexample
  `eviction_by_delete_lets_floor_pass`; vectors
  `registration-expiry/eviction-by-delete-lets-floor-pass`,
  `registration-expiry/eviction-holds-floor-until-lapse`,
  `registration-expiry/lost-acknowledgement-is-conservative`,
  `schema-fleet/contracting-script-waits-for-lapse-and-wait`.
- **Kind.** design change. The constants are proposals; none exists in the
  code: lifetime 120 s, heartbeat interval 30 s, margin 15 s, skew 5 s.

### LIFE-21 Serving transactions have no deadline

- **Requires.** A transaction commits only within 30 seconds of its begin on
  the replica's own clock, and still under the schema guard of LIFE-4. The
  minimum serving generation is raised only when every remaining
  registration row is at or above it and 40 seconds (at least the deadline
  plus twice the skew bound) have passed on the registry's clock since the
  most recent lapse.
- **Code today.** Serving transactions have no deadline. The PostgreSQL pool
  sets no statement or lock timeout
  (`hub-db/backend/sqlx/postgres_pool.rs:18-33`), MySQL uses defaults
  (`hub-db/backend/sqlx.rs:226-232`), and SQLite has a 5 second busy timeout
  (`sqlx.rs:138`). Only offline PostgreSQL snapshot capture sets timeouts
  (`hub-db/backend/postgres_snapshot.rs:49-74`).
- **Status.** confirmed.
- **Consequence.** A transaction begun before a contracting step can still
  be open when the minimum is raised, and the commit guard must then abort
  it.
- **Support.** `commit_iff_timely`, `raise_excludes_only_stopped`,
  `floor_can_rise`; counterexample `no_wait_forces_abort`; vectors
  `registration-expiry/commit-deadline-on-replica-clock`,
  `registration-expiry/raise-after-wait-needs-no-abort`,
  `registration-expiry/raise-without-wait-forces-abort`.
- **Kind.** design change. The deadline and the wait are proposals.

## Versions between components

### LIFE-6 The capability reply carries one version, not a set per family

- **Requires.** Each component advertises the protocol versions it speaks by
  family and its named capabilities. An operation is issued at the highest
  version of its family both sides speak, only when the peer advertises
  every capability it needs; withdrawing one family fails nothing else.
- **Code today.** `StorageCapabilities`
  (`hub-db/storage_work.rs:53-78`, `deny_unknown_fields`) carries one
  `version: u8`, a flag, `operations`, and limits. The Worker serves it
  (`hub-worker/hybrid.rs:1427-1431`); the native service probes at startup,
  when the indexing surface is created, and per live-metadata batch
  (`storage_work.rs:392-418`, `validate_capabilities` at `:1347`). Nothing
  is persisted and there is no periodic probe. `StorageWorkPlan.version`
  (`:501-504`) is rejected unless it is 1 (`:988`). The design page says
  versions are exchanged at startup and exposed in health
  (`hybrid/storage-work-protocol.md:428-430`); health exposes none.
- **Status.** confirmed.
- **Consequence.** Two releases cannot overlap on a storage protocol
  version: the first plan at a second version is refused by every executor
  of the first.
- **Support.** `negotiate_agreed`, `negotiate_complete`,
  `withdrawn_family_fails_closed`, `other_families_unaffected`; vectors
  `version-negotiate/agree-highest-common-version`,
  `version-negotiate/no-common-version-fails-only-that-family`,
  `version-negotiate/missing-capability-fails-closed`.
- **Kind.** design change. The specification follows the design page.

### LIFE-7 A delete request without the version member is accepted on input

- **Requires.** The delete request's version member is required even when
  null. A current executor rejects a request in which the member is absent,
  even when it holds a receipt, replays a receipt when the member is present
  and null, and performs a fresh delete only under a recorded version.
- **Code today.** `expected_provider_version`
  (`hub-db/storage_work.rs:336-338`) is an `Option<String>` with
  `#[serde(default)]` and no `skip_serializing_if`, so the issuer always
  writes it (test at `:1636-1680`), but a reader built from the same type
  accepts an absent member. The Worker's `recover_delete`
  (`hybrid_object_state.rs:204-228`) replays a terminal receipt first and
  then refuses a missing version.
- **Status.** confirmed.
- **Consequence.** The member is required on output and tolerated on input.
  An issuer that omits a null member is not rejected by the schema, and an
  executor from before the member existed would delete unconditionally.
- **Support.** `legacy_rejects_issued`, `conditional_never_unconditional`,
  `fresh_delete_requires_version`, `receipt_replays`; counterexample
  `omitted_null_weakens`; vectors
  `version-negotiate/legacy-executor-rejects-required-member`,
  `version-negotiate/omitted-null-condition-weakens-delete`.
- **Kind.** correctness.

### LIFE-8 No registry of running releases

- **Requires.** Components register their release. A plan is issued only at
  a version every registered release accepts. A release joins only within
  one release of every registered one and only once it accepts the version
  of every plan in flight. Release N+1 shares at least one protocol version
  with release N, and skipping a release is refused.
- **Code today.** There is no version registration or heartbeat table,
  `controller_leases` has no version column, and supervisor heartbeats are
  in memory (`supervisor.rs:50-75`). The design page states the need
  without a mechanism (`hybrid/storage-work-protocol.md:431-433`).
- **Status.** confirmed (absence, by search).
- **Consequence.** Nothing stops a plan from being delivered to a release
  that cannot read it during a rollout.
- **Support.** `never_empty`, `inflight_understood`, `delivery_understood`,
  `rollout_can_proceed`; counterexamples `skipping_release_empties`,
  `join_before_expiry_strands_plan`; vectors
  `version-negotiate/rolling-upgrade-keeps-common-version`,
  `version-negotiate/skipping-release-refused`,
  `version-negotiate/join-waits-for-plan-expiry`.
- **Kind.** design change.

## Sealing keys

### LIFE-9 Key rotation keeps no durable record

- **Requires.** Rotation is a durable state machine (stable, announced,
  resealing, stable) with membership and acknowledgement rows. Resealing
  begins only when every serving replica acknowledged holding both keys; the
  old key is retired only by a step that verifies, in its own transaction,
  that no row is sealed under it. Every transaction that writes a sealed
  value locks the rotation row. A replica that joins again has its
  acknowledgement cleared, because a restarted process may hold a smaller
  keyring.
- **Code today.** `reseal_database_secrets` makes three passes with a
  per-row compare-and-swap, records nothing about the rotation, and does not
  check that replicas hold both keys
  (`crates/hub/aos-hub-native/src/auth/seal.rs:168-243`).
- **Status.** confirmed.
- **Consequence.** A replica without the new key cannot open resealed rows;
  a writer can seal under a key a serving replica lacks; an old key dropped
  early strands rows.
- **Support.** `rows_decryptable`, `writer_key_held`,
  `retired_seals_nothing`, `resealing_completes`; counterexamples
  `early_drop_strands_row`, `unacknowledged_reseal_strands_writer`; vectors
  `seal-rotate/rotation-completes`,
  `seal-rotate/drop-any-key-strands-row`,
  `seal-rotate/no-acknowledgement-strands-writer`,
  `seal-rotate/stale-acknowledgement-cleared-on-rejoin`.
- **Kind.** correctness.

### LIFE-10 Key identifiers are labels

- **Requires.** A key's identifier is derived from the key material.
- **Code today.** The reseal skips a row whose key identifier equals the
  target's (`hub-native/auth/seal.rs:180`, `:202`, `:222`); a single-key
  file gets the identifier `default`
  (`crates/hub/aos-hub-model/src/auth/seal.rs:48`, `:141`).
- **Status.** confirmed. The keyring parser was not read in full.
- **Consequence.** Two different keys with one label make the reseal skip a
  row the new key cannot open.
- **Support.** `same_id_skips`, `derived_id_exact`.
- **Kind.** correctness.

### LIFE-19 Nothing ties dropping a key to the backups still retained

- **Requires.** A superseded key leaves the keyring only when no row of the
  database and no retained backup is sealed under it, and its retired record
  is forgotten only after the key has left the keyring.
- **Code today.** The code keeps no rotation record (LIFE-9) and no
  retention catalogue of archives (LIFE-22), so there is nothing such a
  check could read. The path by which an operator removes a key was not
  examined.
- **Status.** reported.
- **Consequence.** A key dropped once the live rows are resealed leaves a
  restored backup with rows nobody can open.
- **Support.** `Keys.rows_decryptable`, `Keys.archives_decryptable`,
  `Keys.forgotten_unreferenced`, `Keys.key_can_be_dropped`; counterexample
  `Keys.early_drop_strands_backup`; vectors
  `lifecycle-prune/key-kept-while-backup-retained`,
  `lifecycle-prune/key-dropped-early-strands-backup`.
- **Kind.** correctness.

## Backup and restore

### LIFE-12 Restore does not fence the old deployment

- **Requires.** A restore mints a deployment incarnation in an external
  authority ledger that is never restored backwards. Every store and guard
  write names its incarnation and the authority compares it in the same
  conditional write.
- **Code today.** The snapshot workflow lists
  `activation_and_old_writer_fencing` as a pending requirement
  (`crates/hub/aos-hub-native/src/snapshot/workflow.rs:14-16`, `:337-368`).
  The design page says a move that preserves the Hub identity fences the old
  deployment before the target serves writes
  (`state-deployment-and-portability.md:240-241`) and gives no mechanism.
- **Status.** confirmed (by search of that file).
- **Consequence.** The restored deployment and the one it replaces both
  write.
- **Support.** `writes_never_interleave`, `writes_by_current`;
  counterexample `unfenced_restore_two_writers`; vectors
  `restore/restore-fences-old-deployment`,
  `restore/second-restore-fences-first`,
  `restore/unfenced-restore-two-writers`.
- **Kind.** correctness.

### LIFE-13 Restore does not reconcile before accepting writes

- **Requires.** A restored deployment starts in reconciling mode and accepts
  no upload, publication, or deletion until a complete inventory is
  reconciled. A garbage row survives only if its object exists and its
  per-key guard records no publication; the guard must therefore record
  "published". Stored objects the image does not know are recorded
  untracked, and a published record whose object is absent is recorded
  missing. LIFE-17 states the rule for every other class of row.
- **Code today.** None; `application_and_object_closure` is a pending
  requirement in the same file as LIFE-12. The design page says a restore
  "requires reconciliation before accepting writes"
  (`state-deployment-and-portability.md:228-230`).
- **Status.** confirmed (by search of that file).
- **Consequence.** A row that was garbage at capture and published afterwards
  is collected by the restored deployment.
- **Support.** `published_never_deleted`, `collect_spares_published`,
  `reconciled_accounts_for_store`, `reconciled_garbage_unpublished`;
  counterexample `unreconciled_restore_deletes_published`; vectors
  `restore/reconciling-admits-no-writes`,
  `restore/published-after-capture-recorded-untracked`,
  `restore/unreconciled-restore-deletes-published`.
- **Kind.** correctness.

### LIFE-17 Nothing re-derives restored rows from the state outside SQL

- **Requires.** Reconciliation is led by the state outside SQL for every
  class of row. Published records are the guards' record and the pointer is
  the authority's. Upload sessions survive only with an open guard, and
  orphan guards are closed. A deletion job survives only without a receipt
  and while its object is still garbage; deletion is plan, execute, settle,
  with a receipt keyed by job and object written in the same conditional
  write as the delete, and job identities are not reused across
  incarnations. Quota charges are the inventory. A restore refuses an image
  outside the binary's schema range and migrates to the newest generation
  before it reconciles.
- **Code today.** None of this exists; `application_and_object_closure`,
  `external_credential_custody`, `live_external_journal_continuity`, and
  `activation_and_old_writer_fencing` are pending requirements
  (`hub-native/snapshot/workflow.rs:363-369`).
- **Status.** confirmed.
- **Consequence.** A restored deployment serves again a publication
  withdrawn after the backup, deletes the object the pointer names, redoes a
  deletion that finished after the backup, and charges quota for an
  inventory that has moved on. A reconcile rule that re-asserts the image's
  published records has the first of these faults even when the restore is
  fenced.
- **Support.** `served_is_published`, `pointer_never_dangles`,
  `deletions_execute_once`, `sessions_match_guards`,
  `quota_matches_inventory`, `serving_schema_current`,
  `restore_refuses_unsupported`; counterexamples
  `unreconciled_restore_dangles_pointer`,
  `sql_led_reconcile_revives_withdrawn`; vectors
  `restore/withdrawn-after-capture-served-again`,
  `restore-reconcile/withdrawn-after-backup-stays-withdrawn`,
  `restore-reconcile/unreconciled-restore-dangles-pointer`,
  `restore-reconcile/deletion-finished-after-backup-not-redone`,
  `restore-reconcile/upload-sessions-follow-guards`.
- **Kind.** correctness.

### LIFE-16 Restore installs lease, epoch, and job rows as the backup has them

- **Requires.** No coordination row is installed as the backup has it, and
  all of them are installed in one transaction on the restored database
  before the authority admits the new incarnation. A lease row has its
  holder cleared and its generation raised to a floor kept outside SQL. An
  epoch is set strictly above its floor. A job table carries the deployment
  incarnation the authority mints in the same restore, and an owner step
  presents a ticket of incarnation and claim number. The floor is a ceiling
  reserved outside SQL before values are issued, or the incarnation carried
  in the high part of the value. A floor that is too low refuses the whole
  restore.
- **Code today.** Snapshot restore inserts rows verbatim, with no treatment
  of lease rows, claim counters, or epochs
  (`hub-db/backend/postgres_snapshot.rs:369-`,
  `hub-native/snapshot/restore.rs`).
- **Status.** confirmed.
- **Consequence.** After a restore a lease generation is granted a second
  time and both holders write; a collection plan computed before the restore
  passes its epoch comparison and deletes a referenced object; a claim
  number is issued to a second worker and the first worker's completion is
  accepted on it.
- **Support.** `Floor.values_never_repeat`, `RestoreLease.writers_exclusive`,
  `RestoreEpoch.applied_plans_valid`, `RestoreJob.results_recorded_once`,
  `restore_fences_all`, `restored_claimed_can_exit`; counterexamples
  `unfloored_restore_regrants`, `unfloored_restore_applies_stale_plan`,
  `unstamped_restore_reissues_claim`, `unfloored_restore_repeats`,
  `lease_unfloored_regrants`, `epoch_unfloored_applies_stale_plan`,
  `jobs_unstamped_reissue_claim`; vectors
  `restore-coordination/lease-unfloored-restore-regrants-generation`,
  `restore-coordination/epoch-unfloored-restore-applies-stale-plan`,
  `restore-coordination/job-unstamped-restore-reissues-claim`,
  `restore-system/one-restore-fences-every-earlier-holder`,
  `restore-system/backup-installed-whole-or-not-at-all`.
- **Kind.** correctness.

### LIFE-14 Restore resurrects revoked credentials

- **Requires.** Revocations are logged in the external authority. After a
  restore every credential is refused until the database has applied the
  whole log, and a revocation is accepted only from a database that is in
  sync.
- **Code today.** SQL is the only authority: `tokens.revoked_at`
  (`schema.sql:657-671`), written by `revoke_token`
  (`hub-db/db/queries/identity/tokens_mutations.rs:218-226`) and checked per
  request by `live_token_auth_by_id` (`tokens_helpers.rs:6-80`). Outside SQL
  there is only a key-value tombstone `tokrev:{id}` with a 600 second
  lifetime whose write error is ignored
  (`caches/configuration_mutations.rs:486-494`). On `hub_auth` delivery
  routes, bearer admission now calls `require_live_claims`
  (`crates/hub/aos-hub-service/src/connect.rs:1283-1301`,
  `crates/hub/aos-hub-service/src/service/operations/identity/authorization_mutations.rs:59-74`),
  checking live provenance in SQL rather than verifying the signature alone,
  which still trusts the restored SQL state.
- **Status.** confirmed. That sessions and transient authentication state
  restore empty was not re-verified.
- **Consequence.** A restore makes every token revoked after the backup
  valid again, permanently. Operationally, a deployment refreshes the
  authority's epoch on a bounded interval, so a fenced old deployment may
  honour a since-revoked credential for reads until its next refresh.
- **Support.** `revoked_never_accepted`; counterexample
  `unsynced_restore_resurrects_credential`; vectors
  `restore/revoked-credential-stays-revoked`,
  `restore/unsynced-restore-resurrects-credential`,
  `restore/sessions-restore-empty`.
- **Kind.** correctness.

### LIFE-18 Revocation records are never pruned

- **Requires.** The authority keeps a monotone revocation epoch separate
  from the log, and a horizon: the greatest expiry of any pruned entry. An
  entry is pruned once the credential's expiry has passed on every clock
  within the skew bound. A sync drops every credential the log lists and
  every credential whose expiry is at or before the horizon, and a
  credential is not issued with an expiry at or before the horizon.
- **Code today.** `tokens` and `refresh_token_families` are never pruned;
  `retention_prune.rs` prunes sessions (`:365-382`), device codes
  (`:391-408`), magic links (`:417-434`), and WebAuthn challenges
  (`:443-460`), each subtracting `RETENTION_CLOCK_SKEW_GRACE_SECS = 300`
  (`:37`). There is no revocation log to prune (LIFE-14).
- **Status.** confirmed.
- **Consequence.** Revoked token rows accumulate for the life of the
  deployment. A pruning rule added without the horizon lets a credential
  that was revoked and pruned be accepted again from a restored backup.
- **Support.** `Revocation.revoked_never_accepted`,
  `Revocation.entry_can_be_pruned`, `Revocation.pruned_expired_everywhere`;
  counterexample `Revocation.prune_without_horizon_revalidates`; vectors
  `lifecycle-prune/revocation-pruned-then-old-backup-restored`,
  `lifecycle-prune/revocation-pruned-without-horizon-revalidates`,
  `lifecycle-prune/revocation-prune-waits-for-expiry-on-every-clock`.
- **Kind.** lifetime.

### LIFE-22 Only an archive at the binary's exact generation restores, and no archive is retained by rule

- **Requires.** An archive is verified in this order: signature, pinned
  signer, digest, row count, generation matching the manifest, lineage, not
  newer than the binary, not older than the oldest generation the binary
  migrates from, every sealing key on the keyring. Any generation in that
  range is accepted and migrated before reconciliation; an older archive is
  restored through an intermediate release. Retention keeps one drilled,
  in-range archive at all times: the sweep refuses to delete the last one,
  and a release that narrows the range is adopted only when an archive
  restorable under the new range exists.
- **Code today.** An archive is `metadata.aosh`, `private.aosh`, and
  `archive.json`, with an Ed25519-signed root carrying per-stream SHA-256,
  byte, and frame counts
  (`hub-db/snapshot/archive/root/mod.rs:55-97`) and a
  `SnapshotSchemaManifest` (`hub-db/snapshot/mod.rs:307-318`). Restore
  verifies signature, streams, and row counts
  (`hub-native/snapshot/restore.rs:85-91`, `:105-108`, `:129-138`,
  `:547-593`), and its schema callback requires the identity to equal
  `SCHEMA_IDENTITY` and the version to equal the script count
  (`:404-424`). No retention or pruning of archives exists.
- **Status.** confirmed.
- **Consequence.** Every backup taken before the latest migration stops
  being restorable by the current binary, and nothing ensures a restorable
  archive exists at any moment.
- **Support.** `verify_ok_iff`, `verified_restores`,
  `intermediate_release_bridges`, `Catalogue.coverage_kept`,
  `Catalogue.can_cover`; counterexample
  `Catalogue.prune_any_loses_coverage`; vectors
  `backup-verify/verified-archive-accepted`,
  `backup-verify/schema-range-refusals`,
  `backup-verify/old-archive-restored-through-intermediate-release`,
  `backup-verify/release-narrowing-range-needs-fresh-backup`,
  `backup-verify/sweep-keeps-last-restorable`,
  `backup-verify/age-only-sweep-deletes-last-restorable`.
- **Kind.** lifetime.
