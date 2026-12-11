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

### LIFE-4 Periodic and health-probe schema-drift checks fail closed on Native and Worker, while per-transaction guards remain open

- **Requires.** Every transaction commits only if the schema row still serves
  its binary, and each replica re-checks the row and its registration at most
  every 30 seconds and before each background-loop iteration, and stops
  serving when the check fails.
- **Code today.** Both Native (`TaskSupervisor::spawn_schema_drift_check` at
  `hub-native/supervisor.rs:55`, `:130`, `:145`, wired in
  `hub-native/serve_cmd.rs`) and Worker `HubDb`
  (`hub-worker/runtime_gate.rs:12-120`, `hub-worker/entry/durable_objects.rs:243`,
  `:627-645`, `hub-worker/sqldobackend.rs:452`) run 30-second periodic
  schema-drift re-checks via `Database::require_schema_identity`, and both
  Native (`/healthz` and `/-/health` at `hub-native/server.rs:830-831`,
  `:1092-1128`) and Worker (`/healthz` and `/-/health` at
  `hub-worker/entry/durable_objects.rs:306-315`, `:633`,
  `hub-worker/entry/mod.rs:326-327`, `hub-worker/runtime_gate.rs:30-120`)
  now force live schema-identity and `minimum_serving_generation` drift
  checks and return `503 Service Unavailable` immediately on drift. The
  remaining gaps are that individual SQL transactions still do not re-check
  `minimum_serving_generation` in-batch, and durable replica registrations
  do not yet exist (`LIFE-3`).
- **Status.** confirmed.
- **Consequence.** Both Native and Worker readiness probes and 30-second
  background checks now fail closed immediately on schema-identity or
  `minimum_serving_generation` drift, while in-flight transactions still
  lack per-transaction SQL schema-range guards.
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
  a time the ledger is per statement (formerly `LIFE-23`, now under
  [Conforming](#conforming)).
- **Code today.** MySQL now maintains a durable per-statement forward
  migration ledger with `information_schema` DDL effect probes in
  `instance_config` (`hub-db/backend/sqlx/schema_migration/mysql.rs:201`,
  `:277`, `:463-560`, `LIFE-23` conforming), whereas SQLite
  (`hub-db/backend/sqlx/schema_migration.rs:29-86`) and PostgreSQL
  (`schema_migration/postgres.rs:18-85`) execute migrations inside wrapping
  transactions without a separate per-script ledger row.
- **Status.** confirmed for MySQL, SQLite, and PostgreSQL.
- **Consequence.** Non-transactional MySQL initialization and forward
  upgrades now resume statement by statement from crashes, while transactional
  SQLite and PostgreSQL rely on transaction rollback rather than a separate
  per-script ledger.
- **Support.** `finish_applies_whole_script`, `drain`,
  `initialize_reachable`; counterexample `unsafe_replay_applies_twice`;
  vectors `schema-admit/crash-mid-script-resumes`,
  `schema-admit/unsafe-replay-applies-twice`.
- **Kind.** lifetime. It adds a requirement on every script: each statement
  is replay-safe.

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

### LIFE-9 Durable sealing-key rotation and reseal verification are implemented, while sealed-write locking and startup replica registration remain open

- **Requires.** Rotation is a durable state machine (stable, announced,
  resealing, stable) with membership and acknowledgement rows. Resealing
  begins only when every serving replica acknowledged holding both keys; the
  old key is retired only by a step that verifies, in its own transaction,
  that no row is sealed under it. Every transaction that writes a sealed
  value locks the rotation row. A replica that joins again has its
  acknowledgement cleared, because a restarted process may hold a smaller
  keyring.
- **Code today.** `hub-db/db/sealing_rotation.rs` now persists a durable
  `SealingKeyRotationRecord` (`Stable`, `Announced`, `Resealing`) in
  `instance_config` (`sealing_key_rotation_state`, classified in
  `hub-db/snapshot/json.rs:85`), enforcing replica registration with rejoin
  ack clearing (`register_sealing_replica` at `:429`), keyring
  acknowledgements (`acknowledge_sealing_replica_keyring` at `:506`),
  announcement (`announce_sealing_key_rotation` at `:548`), all-replica
  dual-key gating before resealing (`begin_sealing_key_reseal` at `:599`),
  live-row verification (`complete_sealing_key_reseal` at `:661`,
  `live_sealed_key_ids` at `:818`), and rotation-checked resealing in
  `reseal_database_secrets` / `reseal_database_secrets_with_rotation`
  (`hub-native/auth/seal.rs:180-309`). The remaining gaps are that ordinary
  sealed-value writers (`org_idp_configs`, `draft_signing_key`,
  `invitations`) do not yet lock `sealing_key_rotation_state` in their
  committing SQL batch, and serving replicas do not yet automatically call
  `register_sealing_replica` / `acknowledge_sealing_replica_keyring` at
  startup.
- **Status.** confirmed.
- **Consequence.** Durable rotation phases, replica acknowledgements,
  rejoin ack clearing, and live-row reseal verification are enforced, while
  concurrent sealed-value writes racing a rotation transition and automatic
  startup replica registration remain open.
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
  (see also [UP-17](upload.md#up-17-post-restore-direct-upload-reconciliation-helpers-are-implemented-while-production-orchestration-and-orphan-guard-discovery-remain-open),
  [PUB-D1](publication.md#pub-d1-publication-steps-are-incarnation-fenced-and-post-restore-reconciliation-retires-stranded-rows-while-automated-external-store-discovery-remains-open),
  [PUB-D2](publication.md#pub-d2-whole-registry-post-restore-reconciliation-covers-publications-index-builds-stages-and-watermarks-while-channel-flooroffset-receipts-and-mirror-rebuilds-remain-open)).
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

## Conforming

- **Durable MySQL per-statement forward-migration ledger with
  `information_schema` DDL probes (formerly `LIFE-23`, confirmed).**
  `bootstrap_fresh_mysql_tracking` and the per-statement forward-migration
  ledger persisted in `instance_config`
  (`hub-db/backend/sqlx/schema_migration/mysql.rs:201`, `:277`, `:463-560`,
  `hub-db/backend/schema_lineage.rs:41`, `:55`) probe `information_schema`
  for committed DDL effects before re-executing statements, allowing
  interrupted non-transactional MySQL initialization and forward upgrades to
  resume cleanly statement by statement without re-running committed DDL
  (`resumes_from_any_crash`, `statements_apply_once`,
  `schema-ledger/crash-between-execute-and-record-resumes`).
- **Backup-retention sealing-key drop guards and archive retention coverage
  (formerly `LIFE-19` and `LIFE-22`, confirmed).**
  `BackupRetentionCatalogue` (`hub-db/db/sealing_rotation.rs:274-345`,
  `:840-1045`, classified in `hub-db/snapshot/json.rs:92`) tracks retained
  backup archives with sealing `key_id`s, schema generations, and drill
  status; `retire_sealing_key` (`:708`) refuses to retire any key referenced
  by live rows or retained backups, and `forget_retired_sealing_key` (`:765`)
  waits until every replica acknowledges dropping the key;
  `remove_retained_backup_archive` (`:952`) enforces the last-restorable
  drilled-archive sweep guard; `check_release_schema_range_narrowing`
  (`:1031`) enforces backup coverage before narrowing the restorable schema
  range; and `verify_staged_archive_sealing_keys`
  (`hub-native/snapshot/restore.rs:97`, `:159`, `:340`, `:490`) verifies
  every archive-referenced sealing key across contiguous restorable ranges
  before mutating target databases (`Keys.archives_decryptable`,
  `Catalogue.coverage_kept`, `backup-verify/sweep-keeps-last-restorable`,
  `lifecycle-prune/key-kept-while-backup-retained`).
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
