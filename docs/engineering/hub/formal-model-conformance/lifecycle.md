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

### LIFE-1 Migrators enforce minimum_serving_generation, while still stamping version-suffixed identity

- **Requires.** The stored identity is a lineage only. A binary adopts any
  database of its lineage whose generation it can still migrate from and
  whose minimum serving generation it meets, then migrates forward.
- **Code today.** `admit_serving_window_with_floor` and
  `admit_sqlite_window_with_floor`
  (`crates/hub/aos-hub-db/src/backend/schema_lineage.rs:297`, `:392`) are wired
  across SQLite (`schema_migration.rs`), PostgreSQL
  (`schema_migration/postgres.rs`), MySQL (`schema_migration/mysql.rs`),
  Worker SqlDO (`hub-worker/sqldobackend.rs`), `require_schema_identity`
  (`hub-db/db/queries/runtime/lifecycle_helpers.rs:47`, `:68`), authority
  bootstrap, and OCI cleanup, adopting any database in `SCHEMA_LINEAGE` whose
  persisted `minimum_serving_generation` floor (`instance_config`) the binary
  meets (`LIFE-2`, now conforming). The remaining gap is that migrators
  still stamp version-suffixed `SCHEMA_IDENTITY` (`schema_migration.rs:69`,
  `:83`) rather than bare `SCHEMA_LINEAGE`.
- **Status.** confirmed.
- **Consequence.** Earlier-release databases in the same lineage are adopted
  and migrated forward under `minimum_serving_generation` across all four
  engines; dropping the version suffix from the stored identity string
  remains a minor cleanup.
- **Support.** `legacy_strands`, `legacy_forward_dead`;
  `lineage_adopts_older`, `upgrade_reachable`; vector
  `schema-admit/created-by-earlier-release-adopted`.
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

### LIFE-4 Periodic schema-drift checks are wired on Native and Worker, while per-transaction guards remain open

- **Requires.** Every transaction commits only if the schema row still serves
  its binary, and each replica re-checks the row and its registration at most
  every 30 seconds and before each background-loop iteration, and stops
  serving when the check fails.
- **Code today.** Both Native (`TaskSupervisor::spawn_schema_drift_check` at
  `hub-native/supervisor.rs:131`, wired in `hub-native/serve_cmd.rs`) and
  Worker `HubDb` (`hub-worker/runtime_gate.rs:12-71`,
  `hub-worker/entry/durable_objects.rs:595`, `hub-worker/sqldobackend.rs:452`)
  now run a 30-second periodic schema-drift re-check via
  `Database::require_schema_identity`
  (`hub-db/db/queries/runtime/lifecycle_helpers.rs`), enforcing both
  `ServingVersionWindow` and persisted `minimum_serving_generation` and
  failing closed on drift. The remaining gaps are that individual SQL
  transactions still do not re-check `minimum_serving_generation` in-batch,
  replica registrations do not yet exist (`LIFE-3`), and `/healthz` still
  only pings.
- **Status.** confirmed.
- **Consequence.** Both Native servers and Worker `HubDb` activations now
  fail closed within 30 seconds when schema lineage or
  `minimum_serving_generation` drifts outside the binary's window, while
  in-flight transactions lack per-transaction SQL schema-range guards.
- **Support.** `commits_in_range`, `work_is_fresh`; counterexamples
  `excluded_replica_still_serving`, `unguarded_commit_out_of_range`; vectors
  `schema-admit/excluded-replica-fails-closed`,
  `schema-admit/stale-check-refuses-work`,
  `schema-admit/unguarded-commit-out-of-range`.
- **Kind.** correctness.

### LIFE-5 A crash inside a migration script leaves no mark

- **Requires.** A per-script ledger on every engine: mark the script
  started, apply replay-safe statements, record the generation. Fresh
  initialization creates the row first and then migrates, so a crash during
  initialization resumes. On an engine whose schema statements commit one at
  a time the ledger is per statement
  ([LIFE-23](#life-23-fresh-mysql-initialization-is-resumable-but-forward-scripts-still-lack-a-per-statement-ledger)).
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

### LIFE-23 Fresh MySQL initialization is resumable, but forward scripts still lack a per-statement ledger

- **Requires.** On an engine whose schema statements commit one at a time
  and cannot be rolled back, the migrator creates the ledger table first
  (`CREATE TABLE IF NOT EXISTS`), inserts the ledger row at the baseline
  before any script, and then probes, executes if absent, and records each
  statement. Every statement comes with a test for its effect. Admission
  treats "ledger table and no row" as an initialization in progress.
- **Code today.** `bootstrap_fresh_mysql_tracking`
  (`hub-db/backend/sqlx/schema_migration/mysql.rs:201`) now classifies
  interrupted fresh tracking-table bootstrap (1-3 empty tracking tables with
  zero application tables or rows) as resumable fresh initialization rather
  than `RESET_REQUIRED`, and fresh initialization resumes cleanly after the
  version-0 baseline row is inserted. The remaining gap is that there is no
  per-statement ledger with effect probes, and a crash mid-script during a
  MySQL forward upgrade ([LIFE-5](#life-5-a-crash-inside-a-migration-script-leaves-no-mark))
  is not yet resumable statement by statement.
- **Status.** confirmed.
- **Consequence.** Interrupted fresh MySQL initialization is now resumable
  from any point during tracking bootstrap or script application, while
  mid-script forward-upgrade crashes still depend on per-statement probing.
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

### LIFE-10 JSON keyrings still permit arbitrary operator labels

- **Requires.** A key's identifier is derived from the key material.
- **Code today.** Single-key files now derive a `sha256-<16-hex>` identifier
  from key material (`crates/hub/aos-hub-model/src/auth/seal.rs`), and
  `row_is_already_current` (`hub-native/auth/seal.rs:169`) authenticates
  ciphertext against active key material so reused JSON keyring labels with
  rotated key material are resealed rather than skipped. The remaining gap
  is that JSON keyrings still accept arbitrary operator-chosen labels rather
  than requiring material-derived identifiers everywhere.
- **Status.** confirmed.
- **Consequence.** Reused labels with rotated key material no longer cause
  reseal to skip rows, while enforcing material-derived key IDs in JSON
  keyrings remains open.
- **Support.** `same_id_skips`, `derived_id_exact`.
- **Kind.** design change.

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

### LIFE-12 Restore bumps deployment_incarnation in SQL, while an external authority ledger for raw store writes remains open

- **Requires.** A restore mints a deployment incarnation in an external
  authority ledger that is never restored backwards. Every store and guard
  write names its incarnation and the authority compares it in the same
  conditional write.
- **Code today.** `Database::apply_post_restore_fencing`
  (`hub-db/db/restore_fencing.rs:452`), called atomically by SQLite and
  PostgreSQL snapshot restores (`hub-native/snapshot/restore.rs:355`,
  `:499`), now monotonically bumps `deployment_incarnation` in
  `instance_config` strictly above both the restored archive's incarnation
  and any caller-supplied `external_incarnation_floor` (failing closed if the
  floor is lower), and threads `deployment_incarnation` into placement scan
  claims, worker job claims, and signed `HybridIngressAssertion` envelopes
  (`RUN-14`, now conforming). The remaining gap is that
  `deployment_incarnation` lives in SQL `instance_config` (relying on
  caller-supplied external floors) rather than an out-of-SQL authority ledger
  checked conditionally on every raw object-store write.
- **Status.** confirmed.
- **Consequence.** Restored deployments now fence stale scan claims, worker
  job claims, ingress envelopes, leases, and epochs atomically at restore
  time, while an external never-restored authority ledger gating raw store
  writes from a still-running old deployment remains open.
- **Support.** `writes_never_interleave`, `writes_by_current`;
  counterexample `unfenced_restore_two_writers`; vectors
  `restore/restore-fences-old-deployment`,
  `restore/second-restore-fences-first`,
  `restore/unfenced-restore-two-writers`.
- **Kind.** correctness.

### LIFE-17 Post-restore reconciliation applies external evidence atomically, while automated external-store discovery remains open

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
- **Code today.** `Database::reconcile_post_restore`
  (`hub-db/db/restore_fencing.rs:787`) now enforces schema lineage admission
  (`require_schema_identity`) and `expected_incarnation`, applies external
  revocation logs or pre-restore token revocations, aborts orphan
  `direct_upload_sessions` not in `confirmed_open_direct_upload_sessions`,
  cancels orphan `oci_upload_sessions` not in
  `confirmed_open_oci_upload_sessions`, retires `withdrawn_publication_ids`,
  and clears post-restore quarantine atomically. The remaining gap is
  automated discovery directly from external object stores, per-key guards,
  and deletion receipts to assemble `PostRestoreReconciliationEvidence` and
  re-derive full inventory and quota charges without operator-supplied lists
  (see also [UP-17](upload.md#up-17-nothing-reconciles-a-session-with-its-guard-after-a-database-restore),
  [PUB-D1](publication.md#pub-d1-publication-steps-are-not-fenced-by-incarnation-after-a-restore),
  [PUB-D2](publication.md#pub-d2-a-registry-is-not-reconciled-as-a-whole-after-a-restore)).
- **Status.** confirmed.
- **Consequence.** Post-restore SQL reconciliation is atomic and fails closed
  on missing revocation or incarnation evidence, while full automated
  store-led discovery of inventory, quota, and guard books remains open.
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

### LIFE-18 Restore revocation horizon is enforced in SQL, while external authority storage and live prune coupling remain open

- **Requires.** The authority keeps a monotone revocation epoch separate
  from the log, and a horizon: the greatest expiry of any pruned entry. An
  entry is pruned once the credential's expiry has passed on every clock
  within the skew bound. A sync drops every credential the log lists and
  every credential whose expiry is at or before the horizon, and a
  credential is not issued with an expiry at or before the horizon.
- **Code today.** `restore_revocation_horizon_at` is now persisted in
  `instance_config` (`hub-db/db/restore_fencing.rs:63`, `:315-359`),
  monotonically advanced and applied to restored tokens during
  `apply_post_restore_fencing` / `reconcile_post_restore` (`:834-848`), and
  enforced against new token issuance (`tokens_mutations.rs`) alongside
  skew-aware SQL pruning (`prune_expired_tokens_and_refresh_families`,
  `hub-db/db/retention_prune.rs:307`, `:518-589`). The remaining gap is that
  the revocation log and pruning horizon are not yet stored in an external
  out-of-SQL authority automatically updated by live revocations and
  `prune_expired_tokens_and_refresh_families`
  ([IAM-26](iam.md#iam-26-post-restore-revocation-sync-fails-closed-while-automatic-live-external-revocation-logging-remains-open)).
- **Status.** confirmed.
- **Consequence.** Restored tokens and new issuances obey a supplied
  monotonic revocation horizon fail-closed, while automatically maintaining
  that log and horizon outside SQL during normal live operation remains open.
- **Support.** `Revocation.revoked_never_accepted`,
  `Revocation.entry_can_be_pruned`, `Revocation.pruned_expired_everywhere`;
  counterexample `Revocation.prune_without_horizon_revalidates`; vectors
  `lifecycle-prune/revocation-pruned-then-old-backup-restored`,
  `lifecycle-prune/revocation-pruned-without-horizon-revalidates`,
  `lifecycle-prune/revocation-prune-waits-for-expiry-on-every-clock`.
- **Kind.** lifetime.

### LIFE-22 Archives verify sealing keys across a contiguous generation range, but still lack retention coverage

- **Requires.** An archive is verified in this order: signature, pinned
  signer, digest, row count, generation matching the manifest, lineage, not
  newer than the binary, not older than the oldest generation the binary
  migrates from, every sealing key on the keyring. Any generation in that
  range is accepted and migrated before reconciliation; an older archive is
  restored through an intermediate release. Retention keeps one drilled,
  in-range archive at all times: the sweep refuses to delete the last one,
  and a release that narrows the range is adopted only when an archive
  restorable under the new range exists.
- **Code today.** `hub-native/snapshot/restore.rs` accepts a contiguous
  classifier-checked restorable generation range, migrates staged archives
  forward, compares PostgreSQL restore counts against post-migration staged
  SQLite retained rows, and now verifies every archive-referenced sealing
  `key_id` against the active keyring via
  `verify_staged_archive_sealing_keys` (`restore.rs:123`, `:297`),
  `restore_sqlite_with_keyring` (`:92`), and `restore_postgres_with_keyring`
  (`:413`) before mutating target databases. The remaining gap is that no
  archive retention catalogue, last-restorable sweep guard, or
  range-narrowing release guard exists
  ([LIFE-19](#life-19-nothing-ties-dropping-a-key-to-the-backups-still-retained)).
- **Status.** confirmed.
- **Consequence.** Older backups within the binary's contiguous migration
  range now fail closed before mutating the target if any sealed row's key is
  absent from the active keyring, while last-restorable retention coverage
  guards remain open.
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

## Conforming

- **Persisted `minimum_serving_generation` enforcement across all four
  database engines (formerly `LIFE-2`, confirmed).**
  `MINIMUM_SERVING_GENERATION_CONFIG_KEY` (`hub-db/backend/schema_lineage.rs:37`),
  `ServingVersionWindow::admits_settled_with_floor` (`:150`),
  `admit_sqlite_window_with_floor` (`:297`), and
  `admit_serving_window_with_floor` (`:392`) persist and enforce
  `minimum_serving_generation` across SQLite (`schema_migration.rs`),
  PostgreSQL (`schema_migration/postgres.rs`), MySQL
  (`schema_migration/mysql.rs`), Worker SqlDO (`hub-worker/sqldobackend.rs`),
  and `Database::require_schema_identity` (`lifecycle_helpers.rs:47`, `:68`).
- **Atomic post-restore quarantine gating mutations until reconciliation
  (formerly `LIFE-13`, confirmed).** `Database::apply_post_restore_fencing`
  (`hub-db/db/restore_fencing.rs:452`, invoked by SQLite and PostgreSQL
  snapshot restores in `hub-native/snapshot/restore.rs:355`, `:499`) sets
  `restore_reconciliation_pending = "1"` atomically and gates mutating
  control, publication, lease (`publish_lease.rs`, `controller_leases.rs`),
  scan (`placement_scan.rs`), worker job (`worker_jobs.rs:54`, `:88-92`), and
  hybrid ingress (`egress_nonce.rs:122`, `server.rs:398`) operations until
  `Database::reconcile_post_restore` (`restore_fencing.rs:787`) clears
  quarantine (`reconciling_admits_nothing`).
- **Fail-closed post-restore credential gating and transient auth wipe
  (formerly `LIFE-14`, confirmed).** `apply_post_restore_fencing`
  (`restore_fencing.rs:452`) atomically wipes transient authentication tables
  (`sessions`, `device_codes`, `magic_links`, `webauthn_challenges`,
  `oidc_flows`, `egress_request_nonces`), advances
  `restore_revocation_floor_at`, and enables `restore_revocation_sync_pending`
  unless an inline `RestoreRevocationLog` is applied; `sessions_helpers.rs:46`
  and `tokens_helpers.rs:60` refuse pre-restore credentials fail-closed until
  synchronized (`revoked_never_accepted`, `restore_empties_transient`; live
  automatic external revocation logging remains tracked under
  [IAM-26](iam.md#iam-26-post-restore-revocation-sync-fails-closed-while-automatic-live-external-revocation-logging-remains-open)
  and [LIFE-18](#life-18-restore-revocation-horizon-is-enforced-in-sql-while-external-authority-storage-and-live-prune-coupling-remain-open)).
- **Atomic post-restore clearing and flooring of lease, epoch, and job rows
  (formerly `LIFE-16`, confirmed).** `apply_post_restore_fencing`
  (`restore_fencing.rs:452-771`, wired into `restore.rs:355`, `:499`) refuses
  any external floor below the restored archive's values, clears
  `publish_leases` and `placement_scan_claims`, expires and bumps
  `controller_leases` above `external_controller_generation_floor`, advances
  `cache_gc_state.epoch` and `oci_registry_state.mutation_epoch` above
  `external_epoch_floor`, resets in-flight `topology_operations` and
  `worker_job_executions`, cancels active `object_deletion_jobs`, and binds
  scan and worker job claim tokens to `deployment_incarnation`
  (`restore_fences_all`, `Floor.values_never_repeat`).
- **Required `expected_provider_version` wire member on conditional deletes
  (formerly `LIFE-7`, confirmed).** `expected_provider_version`
  (`hub-db/storage_work.rs:119`, `:361`) uses `deserialize_explicit_option`
  without `#[serde(default)]`, rejecting an omitted member on input while
  allowing explicit `null` to replay terminal receipts and refuse fresh
  deletes (`hub-worker/hybrid_object_state.rs`, `conditional_never_unconditional`,
  `fresh_delete_requires_version`, `receipt_replays`).
