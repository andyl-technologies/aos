# Conformance: OCI registry

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

In code citations `db/` is `crates/hub/aos-hub-db/src/db/` and `svc/` is
`crates/hub/aos-hub-service/src/`. The design page
[OCI GC and registry deletion](../oci-gc-and-registry-deletion.md) was read
in full for this area; an entry says so where that page describes the code's
behavior and not the specification's.

### OCI-1 The lock and fence are tested by reads of other tables

- **Requires.** The collection lock and the deletion fence are columns of the
  registry state row. Every catalog-affecting writer advances the epoch with
  a statement that also requires both columns null; apply sets the lock on
  the same row and is refused while the fence is held.
- **Code today.** Purge-fence Begin, manifest deletion, and
  `begin_oci_upload_session` / `begin_oci_publication_session` now lock
  `org_usage` and then `oci_registry_state` before guarded rows
  (`db/oci_upload.rs`, `db/oci_publication.rs`, `db/oci_gc/purge_plan.rs`,
  `db/registry_delete_operation.rs`). The remaining gap is that the lock is
  still a separate table `oci_gc_registry_locks` (`db/schema.sql:2548-2552`)
  and the fence a row of `oci_registry_purge_fences`
  (`db/schema.sql:1748-1765`), while `oci_registry_state` holds only the
  epoch and charge counters (`db/schema.sql:1639-1647`), and apply
  (`db/oci_gc/plan.rs`) still inserts into `oci_gc_registry_locks` before
  updating `oci_registry_state`.
- **Status.** confirmed.
- **Consequence.** Purge-fence Begin and catalog-affecting writers that lock
  and advance `oci_registry_state` now serialize on that row in `hubRank`
  order. The exposure that remains is writers that test the lock without
  advancing the epoch ([OCI-2](#oci-2-writers-that-check-the-lock-and-do-not-advance-the-epoch))
  and keeping the lock and fence in separate tables rather than on
  `oci_registry_state`.
- **Support.** counterexample `stale_lock_deletes_tagged`;
  `writer_defeats_apply`, `apply_defeats_writer`, `Excl.reach`; vectors
  `oci-gc/unbacked-lock-check-deletes-tagged`,
  `oci-gc/backed-lock-check-refuses-tag-under-lock`,
  `registry-oci/fence-under-lock-refused`.
- **Kind.** correctness.

### OCI-2 Writers that check the lock and do not advance the epoch

- **Requires.** Two classes of writer and no third: one compares the lock and
  fence and advances the epoch; the other does neither and is proved
  harmless.
- **Code today.** Chunk append checks the lock and fence without advancing
  the epoch (`db/oci_upload.rs:464-474`). So do `begin_oci_upload`
  (`db/oci_upload.rs:135-140`),
  `db/oci_upload/direct_completion.rs:313-316`, and
  `db/oci_upload/external_staging.rs:146-151`. The release projection checks
  the collection lock and not the deletion fence, and may not advance
  (`db/oci_release_projection.rs:327-353`). The admin
  `mutation_epoch_statement` checks both
  (`db/oci_admin/mutation.rs:1332-1343`). Upload cancel
  (`db/oci_upload.rs:1647-1665`) and expire
  (`db/oci_upload/recovery.rs:15-22`) touch neither the state row, the lock,
  nor the fence, which is the specification's quiet class.
- **Status.** confirmed.
- **Consequence.** A writer that checks and does not advance is refused
  during an apply and does not invalidate a plan captured before it, which is
  the wrong half. The specification makes chunk append quiet and the
  projection catalog-affecting.
- **Support.** `ordinary_classified`, `quiet_keeps_applicable`,
  `catalog_affecting_serialized`, `quiet_harmless`.
- **Kind.** correctness.

### OCI-3 The planner still runs a post-traversal unreferenced_since reconciliation step

- **Requires.** `unreferenced_since` is written only by the step that removes
  a row's last root or inserts an unrooted row, and cleared by the step that
  adds a root.
- **Code today.** `reconcile_oci_unreferenced_since`
  (`db/oci_gc/plan.rs:1606`) now runs *after* `traverse_oci_gc_live_graph`
  (only when traversal completes cleanly), checks the full unified root
  predicate, uses `COALESCE(unreferenced_since, ?)`, and skips updates if
  `mutation_epoch` advanced. The remaining gap is that standalone planner
  stamping still exists rather than stamping exclusively on root removal or
  unrooted insert.
- **Status.** confirmed.
- **Consequence.** Live manifest children are no longer stamped early and
  existing grace timestamps are never extended, though removing standalone
  planner reconciliation altogether remains a design cleanup.
- **Support.** counterexample `standalone_stamp_skips_grace`;
  `drop_restarts_grace`, `apply_waits_for_grace`, `rooted_grace_fresh`;
  vectors `oci-gc/standalone-stamp-skips-grace`,
  `oci-gc/stamp-only-with-root-change-keeps-grace`.
- **Kind.** correctness.

### OCI-5 The completion claim is not renewed

- **Requires.** The holder of an upload's completion claim renews it; the
  claim is fenced by a claim number and can be taken over after expiry.
- **Code today.** `Database::renew_oci_upload_completion_lease`
  (`db/oci_upload.rs:949-982`) now provides a version-fenced lease renewal,
  and `run_with_completion_lease_heartbeat` (`svc/oci/upload.rs:63-112`,
  `:1748-1758`) renews `COMPLETION_LEASE_SECONDS = 15 * 60` every
  `COMPLETION_LEASE_HEARTBEAT_SECONDS = 60` seconds during blob and manifest
  materialization. The finishing write remains fenced by bearer identity,
  `resource_version`, state, and `expires_at > now`
  (`db/oci_upload.rs:1558-1560`). The remaining gap is that there is still no
  takeover of a `completing` session by another replica after expiry — the
  sweep fails expired sessions and deletes their claim
  (`db/oci_upload/recovery.rs:34-72`) — and no explicit monotonic claim
  counter separate from `resource_version`.
- **Status.** confirmed.
- **Consequence.** Live long-running pushes now stay renewed under the 60 s
  heartbeat, but a completing session whose holder dies still cannot be taken
  over and finished by another replica.
- **Support.** counterexample `unrenewed_long_push_fails`, `unrenewed_run`;
  `renewed_blocks_fail`, `stale_claim_refused`, `completing_can_complete`;
  vectors `oci-upload/no-renewal-fails-long-push`,
  `oci-upload/renewal-lets-long-push-finish`.
- **Kind.** lifetime.

### OCI-7 Applying collection runs now exit and unlock, but lack a dead action state and undispatched blob restore

- **Requires.** A collection run has two exits. It completes with every
  delete confirmed when its plan is orderly, its targets are current, and
  its jobs have claims left. Otherwise the worker gives the action up: the
  action is recorded dead, and the run finalizes once every action is
  terminal. A candidate with no recorded delete request is made active
  again; one with a dead action after a request is removed and its object
  recorded as leaked for repair. No statement re-targets an action to a
  newer upload version.
- **Code today.** `Database::finalize_failed_oci_gc_generation`
  (`db/oci_gc/worker.rs`), automatic 24-hour stalled-action failure recovery,
  and operator `cancel_stalled_applying_oci_gc_run`
  (`db/oci_gc/cancel.rs:120`, `svc/oci_gc_controller.rs:157`) now ensure
  stalled or failed applying runs exit and release `oci_gc_registry_locks`
  (formerly `CO-5`, now conforming in [coordination.md](coordination.md#conforming)).
  The remaining gap is that action states (`db/schema.sql:3869`) still have
  no separate `dead` state, and undispatched candidates are deleted rather
  than restored to `active`
  ([OCI-9](#oci-9-apply-moves-rows-straight-to-deleting-with-no-restorable-state)).
- **Status.** confirmed.
- **Consequence.** Applying runs no longer permanently wedge
  `oci_gc_registry_locks`, but failed runs cannot restore undispatched blobs
  to `active`.
- **Support.** counterexamples `rigid_stuck`, `rigid_blocks_writers`;
  `applying_can_complete`, `can_unlock`, `finalize_accounts`,
  `Reached.applying_run_can_complete`, `Reached.run_can_confirm`,
  `stale_target_unconfirmable`, `dead_never_confirmed`; vectors
  `oci-gc/no-applying-exit-holds-lock`,
  `oci-gc/applying-run-exits-by-give-up`,
  `registry-oci/confirm-late-landing-blocks-confirmation`,
  `registry-oci/confirm-dead-action-never-confirmed`.
- **Kind.** lifetime.

### OCI-8 Repair plan execution is wired in native only, not in Worker

- **Requires.** An untracked-object repair plan is applied under epoch
  equality with no lock or fence held, its deletes run as jobs, and it always
  reaches an executed or aborted state.
- **Code today.** `OciUntrackedRepairController` (`svc/oci_gc_controller.rs`)
  is now wired in `aos-hub-native` (`serve_cmd.rs`), with explicit
  `abort_oci_untracked_repair_plan` (`db/oci_gc/remediation.rs:1173`) and
  automatic stalled-plan expiration, active `oci_blob_claims` protection,
  and GC-lock / purge-fence checks in repair worker claim and success. The
  remaining gap is that `OciUntrackedRepairController` is wired only in
  `aos-hub-native`, not in `aos-hub-worker`.
- **Status.** confirmed.
- **Consequence.** Native and hybrid deployments execute and expire repair
  plans without deadlocking registry deletion, while Worker-only deployments
  still lack a repair controller loop.
- **Support.** `applying_can_execute`, `mutation_voids_plan`,
  `untracked_is_repairable`, `repair_can_execute`, `leak_can_repair`;
  vectors `oci-repair/plan-applied-and-executed`,
  `registry-oci/collect-leak-after-give-up-repaired`.
- **Kind.** lifetime.

### OCI-9 Apply moves rows straight to deleting, with no restorable state

- **Requires.** `tombstoned` (no delete request recorded, restorable) and
  `deleting` (a request is recorded and may arrive at any time) are different
  states of a blob row, and the delete request is recorded before it is
  sent.
- **Code today.** The `oci_blobs` check allows `active`, `tombstoned`,
  `deleting` (`db/schema.sql:3571`), and apply moves blob rows straight to
  `deleting` (`db/oci_gc/plan.rs:480-482`); no statement sets a blob row to
  `tombstoned`. The request is recorded before it is sent: action rows are
  written at plan time and claimed with a token before the provider call
  (`db/oci_gc/worker.rs:281-287`).
- **Status.** confirmed.
- **Consequence.** A run cannot give a candidate back: with no row state
  that means "no delete was ever requested", the exit of
  [OCI-7](#oci-7-applying-collection-runs-now-exit-and-unlock-but-lack-a-dead-action-state-and-undispatched-blob-restore) cannot restore the
  rows it never touched.
- **Support.** `finalize_accounts`, `stuck_can_complete`; vector
  `oci-gc/undispatched-candidate-restored`.
- **Kind.** correctness.

### OCI-10 Delete actions are dispatched in no parent-child order

- **Requires.** A child's delete request is recorded only when every
  catalogued manifest naming it is already `deleting`.
- **Code today.** The claim selects `ORDER BY action.next_attempt_at,
  action.run_id, action.id LIMIT 100` (`db/oci_gc/worker.rs:269`), and the
  authorization SQL (`:1251-1345`) has no parent or child predicate. Closure
  is checked at apply (`db/oci_gc/plan.rs:433-443`) and at finalize
  (`db/oci_gc/worker.rs:715-735`).
- **Status.** confirmed.
- **Consequence.** With a restorable state in place, a manifest restored by
  a run's exit could name a child whose delete was already sent.
- **Support.** `Orderly.confirms`, `Inv.dispatch`; the parentKept refusal of
  `Hub.Oci.Gc`; vectors `oci-gc/manifest-deleted-before-children`,
  `oci-gc/kept-manifest-protects-children`.
- **Kind.** correctness.

### OCI-13 Staging objects are written before their record

- **Requires.** Staging records the intent before the write, and cleans up
  only a known outcome.
- **Code today.** The staging object is written first
  (`svc/oci/upload.rs:1282`), then the row (`append_oci_upload_chunk` at
  `:1314`, the insert at `db/oci_upload.rs:534-546`). After an unknown
  database outcome the service probes and deletes only when the row is known
  absent; if the probe fails the bytes stay with no row
  (`svc/oci/upload.rs:1322-1333`). Cleanup is driven by rows only
  (`db/oci_upload/recovery.rs:216-241`), and by the design page the
  inventory enumerates only `oci/blobs/sha256/`.
- **Status.** confirmed.
- **Consequence.** A staging object written before a crash or a failed
  probe has no row, and nothing finds it.
- **Support.** `cleaned_leaves_nothing`, `chunks_can_clean`; vectors
  `oci-upload/crash-before-record-object-still-cleaned`,
  `oci-upload/append-requires-recorded-chunk`.
- **Kind.** lifetime.

### OCI-14 Registry deletion does not wait for write requests to settle

- **Requires.** Registry deletion waits for write requests to settle before
  listing: an exact inventory generation begins under the fence with nothing
  in flight. The fence is released by a failed attempt with no condition.
- **Code today.** Purge-fence Begin now locks and advances
  `oci_registry_state.mutation_epoch` first
  (`db/registry_delete_operation.rs`, `db/oci_gc/purge_plan.rs`,
  `db/oci_gc/remediation.rs`), guards against live leases, blob claims, GC
  locks, and expired-plan sweeping (formerly `OCI-20`, now conforming), and
  purge-fence Abort drops the epoch equality pin so a failed attempt releases
  the fence unconditionally. Readiness and commit also block on non-terminal
  `direct_upload_sessions` and `native_direct_uploads`. The remaining gap is
  that neither readiness nor commit checks staging rows, cleanup state, or
  in-flight provider write settlement before accepting an empty inventory
  generation (`db/registry_delete.rs:317-358`).
- **Status.** confirmed.
- **Consequence.** A write request sent before the fence lands after the
  placement was listed empty; the registry is deleted and the object is
  stored with no record.
- **Support.** counterexamples `unsettled_inventory_strands_object`,
  `unsettled_begin_seals_incomplete`; `deleted_leaves_nothing`,
  `fence_can_release`, `landed_from_flight`, `fenced_sends_nothing`,
  `exact_empty_means_empty`, `deleted_stays_empty`; vectors
  `oci-delete-registry/unsettled-inventory-strands-object`,
  `oci-delete-registry/late-write-blocks-inventory`,
  `registry-oci/unsettled-begin-seals-empty-generation`,
  `registry-oci/begin-with-request-in-flight-refused`.
- **Kind.** correctness.

### OCI-16 Finalize releases every committed catalog reservation of the registry

- **Requires.** One committed quota reservation per digest, backed by a
  unique index; every transition names the phase it leaves; finalize
  uncharges exactly the rows it removes.
- **Code today.** Reservation states are `pending`, `reserved`,
  `committed`, `released`, with a unique index on `(owner_kind, owner_id)`
  and none per digest (`db/schema.sql:1649-1665`). Double charging is
  prevented by the claim primary key, the blob primary key, and
  `charged_bytes` recomputed as a sum over blob rows
  (`db/oci_upload.rs:1618-1621`, `db/oci.rs:892-895`). Release at collection
  is in the finalize batch with the row removal
  (`db/oci_gc/worker.rs:633-637`, `:793-796`, `:829-834`). Finalize deletes
  every committed catalog reservation of the registry, not only those of
  the removed digests (`:813-815`), and leaves committed upload-owned
  reservations.
- **Status.** confirmed.
- **Consequence.** After a collection the reservations do not explain
  the charge: blobs that were kept have no committed reservation, and the
  ledger is correct only because the counter is recomputed from blob rows.
- **Support.** `conservation`, `charged_once`, `release_once`,
  `blob_charged_once`, `finalize_returns`, `quota_joined`,
  `collectable_returned_exact`; vectors
  `oci-quota/collection-uncharges-then-repush`,
  `registry-oci/collection-returns-quota`,
  `registry-oci/collect-returns-exactly-row-size`.
- **Kind.** correctness.

### OCI-19 Cancelling a plan leaves its action rows pending

- **Requires.** The job row of a delete action exists, as a claimable job,
  only for a run that holds the lock: it is created in the apply's
  transaction or later while the run applies. Inserting the rows at apply,
  or having cancel and expire retire them in the same transaction, both
  satisfy the requirement.
- **Code today.** The action rows, which are the job rows, are inserted at
  plan time in `persist_oci_gc_plan` (`db/oci_gc/plan.rs:851`). The claim
  query takes only actions whose run is `applying` and holds the lock
  (`db/oci_gc/worker.rs:196-198`, `gc_action_authorization_sql` at
  `:1251`), so a planned run's rows are not claimable. Cancelling a plan
  updates only `oci_gc_runs` (`db/oci_gc/cancel.rs:82`); the file never
  names `oci_gc_placement_actions`.
- **Status.** confirmed for the insert and for cancel. The expiry path was
  not opened.
- **Consequence.** The action rows of an aborted run stay `pending` for
  ever: no claim takes them and nothing removes them.
- **Support.** `orphan_never_ends`, `Reached.job_run_holds_lock`,
  `Reached.job_can_always_end`, `orphan_run`, `orphan_strict`; vectors
  `registry-oci/job-enqueue-before-apply-strands-job`,
  `registry-oci/job-enqueue-before-apply-refused`.
- **Kind.** lifetime.

Constants: the plan review window of 900 s (`db/oci_gc/mod.rs:69`), the
placement action lease of 3600 s (`svc/oci_gc_controller.rs:33`), 8 attempts
(`db/schema.sql:3851`), the completion lease of 900 s, the inventory lease
of 3600 s (`svc/oci_inventory_controller.rs:46`), the inventory freshness of
900 s, and the registry delete lease of 300 s
(`svc/registry_delete_controller.rs:61`) are confirmed. The action retry
delay is a flat 30 s (`db/oci_gc/worker.rs:437`), confirmed; the
specification's doubling from 30 s to a 3600 s cap, its 24 claims, its 30
day retention, and the 60 s completion heartbeat are the specification's
choices. The model does not use the inventory freshness or the delete lease:
it replaces time-based freshness with epoch equality.

Names: `oci_untracked_repair_plans` exists under that name
(`db/schema.sql:4688`). `oci_registry_delete_operations` does not: the
operation is a `topology_operations` row with `operation_kind =
'delete_registry'` (`db/registry_delete_operation.rs:27, 285-292`). The
state-row columns `gc_run_id` and `purge_operation_id` are the
specification's; the lock is `oci_gc_registry_locks.run_id` and the fence a
row of `oci_registry_purge_fences`.

## Conforming

- **Registry-wide root checks on `unreferenced_since` stamping (formerly
  `OCI-4`, confirmed).** `delete_oci_repository_manifest`
  (`db/oci_publication.rs:1610`) and all companion stampers share a unified
  registry-wide root predicate checking `oci_tags`, `oci_release_roots`,
  verified `oci_release_evidence`, `oci_descriptor_edges`, `oci_leases`,
  `oci_upload_sessions`, `oci_publication_sessions`, and
  `staged_release_objects` with `COALESCE(unreferenced_since, ?)`
  (`stamped_has_no_root`, `stamp_has_no_tag`).
- **Unique per-acquisition inventory lease tokens and per-instance collector
  identities (formerly `OCI-6`, confirmed).** `inventory_claim_token`
  (`svc/oci_inventory_controller.rs:1734-1739`) salts each acquisition's hash
  with a fresh UUIDv4 nonce, and `inventory_collector_identities`
  (`crates/hub/aos-hub-native/src/main.rs:2088`, `:2948-2959`) assigns each
  native or hybrid replica unique collector and seed identifiers
  (`superseded_refused`, `usable_empty_means_empty`).
- **No adoption of unclaimed canonical bytes during upload finalize
  (formerly `OCI-11`, confirmed).** `probe_materialized_blob` was removed
  from `svc/oci/upload.rs`, and `oci_pending_uploaded_object_evidence`
  (`db/oci_upload.rs:1275`) binds pending evidence to an active
  `oci_blob_claims` row owned by the current `upload_id` (`pushed_present`,
  `finish_present`).
- **Inventory pages verify `mutation_epoch` including empty pages (formerly
  `OCI-15`, confirmed).** `db/oci_gc/inventory.rs` verifies
  `mutation_epoch` on every page checkpoint (empty and non-empty) as well as
  completion (`usable_exact`, `build_compares_registry_epoch`).
- **Route and OCI namespace enables advance `mutation_epoch` under GC lock
  and purge fence guards (formerly `OCI-18`, confirmed).** All six route and
  OCI namespace epoch bumps (`db/oci_namespaces.rs`, `db/topology.rs`) use
  checked updates guarded against active `oci_gc_registry_locks` and
  collecting `oci_registry_purge_fences` (`catalog_affecting_serialized`).
- **Deletion fence quiescence and repair-plan fencing (formerly `OCI-20`,
  confirmed).** Purge-fence acquisition guards against `oci_leases`,
  `oci_blob_claims`, active GC locks, and expired-plan sweeping; delete
  repair plans no longer bypass `oci_registry_purge_fences`; repair worker
  claim/success enforce GC lock and purge-fence checks; and provider
  inventory protects active `oci_blob_claims` and `oci_blobs`
  (`Reached.shut`, `Reached.can_quiesce`).
- **Quota reservation tracks uploaded session bytes atomically (formerly
  `OCI-21`, confirmed).** `Database::append_oci_upload_chunk_checked`
  (`db/oci_upload.rs:414-605`) atomically increments `org_usage.used_bytes`
  (`:485-510`), `oci_quota_reservations.reserved_bytes` (`:512-532`), and
  `oci_upload_sessions.uploaded_size` (`:563-596`) by the chunk size in one
  `checked_batch` guarded on `uploaded_size = offset` and `resource_version`
  (`Reached.charged`, `Reached.charge_is_uploaded`,
  `Reached.commit_names_uploaded`,
  `registry-oci/charge-finish-commits-uploaded-bytes`).
