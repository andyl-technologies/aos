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
- **Code today.** Purge-fence Begin now locks and advances
  `oci_registry_state` first before its quiescence checks
  (`db/oci_gc/purge_plan.rs:317-340`, `db/oci_gc/remediation.rs:334-342`,
  `db/registry_delete_operation.rs:429-435`), and manifest deletion likewise
  locks and advances `oci_registry_state` first
  (`db/oci_publication.rs:1642-1653`). The remaining gap is that the lock is
  still a separate table `oci_gc_registry_locks` (`db/schema.sql:2548-2552`)
  and the fence a row of `oci_registry_purge_fences`
  (`db/schema.sql:1748-1765`), while `oci_registry_state` holds only the
  epoch and charge counters (`db/schema.sql:1639-1647`). Writers test both
  with `NOT EXISTS` subqueries inside the epoch update
  (`db/oci_upload.rs:249-255`), and apply (`db/oci_gc/plan.rs:256-537`) still
  inserts into `oci_gc_registry_locks` (`:342-346`) before updating
  `oci_registry_state` (`:369-371`, `:526-531`) and does not check the purge
  fence.
- **Status.** confirmed.
- **Consequence.** Purge-fence Begin and catalog-affecting writers that lock
  and advance `oci_registry_state` now serialize on that row. The exposure
  that remains is the writers that test the lock and do not advance the epoch
  ([OCI-2](#oci-2-writers-that-check-the-lock-and-do-not-advance-the-epoch)),
  whose only exclusion from an apply is the subquery, and an apply that can
  commit under a deletion fence.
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

### OCI-3 The planner stamps rows unreferenced on its own

- **Requires.** `unreferenced_since` is written only by the step that removes
  a row's last root or inserts an unrooted row, and cleared by the step that
  adds a root.
- **Code today.** The planner reconciles with a statement of its own
  (`reconcile_oci_unreferenced_since`, `db/oci_gc/plan.rs:1574-1639`, the
  update at `:1624-1626`, called at `:94`). The other stampers are the
  catalog insert (`db/oci.rs:576-580`) and an upload completion that leaves
  the row unrooted (`db/oci_upload.rs:1576-1602`); a claim clears the stamp
  (`:820-822`).
- **Status.** confirmed.
- **Consequence.** A tagged manifest can carry a stale stamp, so after it is
  untagged a run tombstones it at once and the grace period is skipped.
- **Support.** counterexample `standalone_stamp_skips_grace`;
  `drop_restarts_grace`, `apply_waits_for_grace`, `rooted_grace_fresh`;
  vectors `oci-gc/standalone-stamp-skips-grace`,
  `oci-gc/stamp-only-with-root-change-keeps-grace`.
- **Kind.** correctness.

### OCI-4 Manifest delete checks roots in one repository

- **Requires.** Deleting a manifest from a repository checks roots
  registry-wide before stamping the shared blob row, and the stamp counts
  every kind of root: tags, release roots, leases, and upload sessions.
- **Code today.** `delete_oci_repository_manifest`
  (`db/oci_publication.rs:1628-1693`) now locks and advances
  `oci_registry_state` first (`:1642-1653`) and checks registry-wide
  `oci_tags`, `oci_release_roots`, verified `oci_release_evidence`, and
  active parent `oci_descriptor_edges` before stamping
  `oci_blobs.unreferenced_since` (`:1667-1690`). The remaining gap is that
  the stamp predicate does not exclude digests held by live `oci_leases` or
  active `oci_upload_sessions`.
- **Status.** confirmed.
- **Consequence.** Cross-repository tags, release roots, verified evidence,
  and parent manifests now prevent stamping, but a digest held only by a live
  lease or an active upload session can still be stamped unreferenced.
- **Support.** counterexample `same_repository_check_stamps_tagged`;
  `stamped_has_no_root`, `stamp_has_no_tag`; vectors
  `oci-manifest/repository-scoped-stamp-marks-tagged-digest`,
  `oci-manifest/delete-manifest-shared-digest-not-stamped`,
  `registry-oci/table-stamp-marks-leased-digest`,
  `registry-oci/leased-digest-not-stamped`.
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

### OCI-7 An applying collection run has no exit

- **Requires.** A collection run has two exits. It completes with every
  delete confirmed when its plan is orderly, its targets are current, and
  its jobs have claims left. Otherwise the worker gives the action up: the
  action is recorded dead, and the run finalizes once every action is
  terminal. A candidate with no recorded delete request is made active
  again; one with a dead action after a request is removed and its object
  recorded as leaked for repair. No statement re-targets an action to a
  newer upload version.
- **Code today.** `Database::finalize_failed_oci_gc_generation`
  (`db/oci_gc/worker.rs:896-1230`) and bounded lock-expiry recovery in
  `finalize_ready_oci_gc` (`db/oci_gc/worker.rs:1340-1372`) now finalize an
  applying run whose actions are all terminal (`confirmed_absent` or
  `failed`) with at least one failed action once
  `OCI_GC_FAILED_RUN_LOCK_EXPIRY_SECONDS` has elapsed, releasing
  `oci_gc_registry_locks` and recording leak accounting. The remaining gap is
  that cancel still refuses an applying run (`db/oci_gc/cancel.rs:115-122`),
  action states (`db/schema.sql:3869`) still have no separate `dead` state,
  undispatched candidates are not restored to `active`
  ([OCI-9](#oci-9-apply-moves-rows-straight-to-deleting-with-no-restorable-state)),
  and a run stalled with non-terminal (`pending` or `claimed`) actions still
  holds the registry lock
  ([CO-5](coordination.md#co-5-the-oci-collection-lock-has-no-expiry)).
- **Status.** confirmed.
- **Consequence.** Terminal failed runs now release the registry lock after
  the expiry window, unblocking writers, but a run stalled with non-terminal
  actions still holds the lock, and failed runs cannot restore undispatched
  blobs to `active`.
- **Support.** counterexamples `rigid_stuck`, `rigid_blocks_writers`;
  `applying_can_complete`, `can_unlock`, `finalize_accounts`,
  `Reached.applying_run_can_complete`, `Reached.run_can_confirm`,
  `stale_target_unconfirmable`, `dead_never_confirmed`; vectors
  `oci-gc/no-applying-exit-holds-lock`,
  `oci-gc/applying-run-exits-by-give-up`,
  `registry-oci/confirm-late-landing-blocks-confirmation`,
  `registry-oci/confirm-dead-action-never-confirmed`.
- **Kind.** lifetime.

### OCI-8 Repair plans are never executed

- **Requires.** An untracked-object repair plan is applied under epoch
  equality with no lock or fence held, its deletes run as jobs, and it always
  reaches an executed or aborted state.
- **Code today.** Plan and apply have a caller
  (`svc/service/container_admin/mutation.rs:711, 811`). The executor
  functions (`db/oci_gc/repair_worker.rs:79, 283, 417`) are referenced only
  from `db/oci_gc/tests.rs`. An applied repair therefore stays `pending`,
  and a pending repair blocks registry deletion
  (`db/registry_delete_readiness.rs:579-581`).
- **Status.** confirmed.
- **Consequence.** Untracked objects, including those the exit of
  [OCI-7](#oci-7-an-applying-collection-run-has-no-exit) records as leaked,
  are never reclaimed, and a registry with an applied repair cannot be
  deleted.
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
  [OCI-7](#oci-7-an-applying-collection-run-has-no-exit) cannot restore the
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

### OCI-11 A pusher adopts bytes it finds at the canonical key

- **Requires.** A pusher that holds the claim on its digest always writes
  the canonical object under that claim and never adopts bytes it finds at
  the key. A pusher that finds the digest catalogued links to the existing
  row and writes nothing; the reuse goes through the catalogued row only.
- **Code today.** On a claim, finalize looks for recorded evidence, then
  probes the canonical key (`probe_materialized_blob`) and materializes only
  when the probe finds nothing (`svc/oci/upload.rs:1631-1712`); the probe
  reads size and hash and records them (`:2119-2149`). The claim is an
  insert with `ON CONFLICT DO NOTHING` (`db/oci_upload.rs:827-839`), refused
  under the lock or the fence or when a non-active row exists (`:800-808`).
- **Status.** confirmed.
- **Consequence.** A delete request for the bytes found may still be in
  flight, and a conditional delete spares only a newer upload: the push
  returns success and its object is then deleted.
- **Support.** `pushed_present`, `finish_present`, `push_present`,
  `second_push_finishes`, `dedup_finish_accepted`; vectors
  `oci-gc/late-delete-spares-repushed-object`,
  `registry-oci/deduplicated-push-finishes-charged-once`.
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
  (`db/registry_delete_operation.rs:429-435`,
  `db/oci_gc/purge_plan.rs:317-340`, `db/oci_gc/remediation.rs:334-342`),
  and purge-fence Abort drops the epoch equality pin
  (`db/oci_gc/purge_plan.rs:180-190`, `db/oci_gc/remediation.rs:457-483`) so
  a failed attempt releases the fence unconditionally. Readiness
  (`db/registry_delete_readiness.rs:529-557`) and commit
  (`db/registry_delete.rs:248-277`) also block on non-terminal
  `direct_upload_sessions` and `native_direct_uploads` in addition to active
  uploads, publications, and leases. The remaining gap is that neither
  readiness nor commit checks blob claims, staging rows, cleanup state, or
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

### OCI-15 Inventory pages are appended without comparing the epoch

- **Requires.** Inventory pages are appended, and the generation sealed,
  only at the epoch it began at; it is used only while that epoch is
  current.
- **Code today.** The start epoch is stored (`captured_mutation_epoch`,
  `db/schema.sql:3765`, `db/oci_gc/inventory.rs:722`). Page append does not
  compare it (`:888-905`); completion does (`:1086-1090`). Usability is
  epoch equality and an age bound of 900 s (`db/oci_gc/plan.rs:1063-1070`,
  `OCI_GC_MAX_INVENTORY_AGE_SECONDS`, `db/oci_gc/mod.rs:63`). Provider
  writes and deletes do not advance the epoch; recording a write's evidence
  does (`db/oci_upload.rs:1025-1026`).
- **Status.** confirmed.
- **Consequence.** The seal's comparison is the only check that a
  generation describes the registry it began on. An object that lands
  without advancing the epoch is missed by a generation that still seals as
  current; see
  [OCI-14](#oci-14-registry-deletion-does-not-wait-for-write-requests-to-settle).
- **Support.** `usable_exact`, `mutation_retires_generation`,
  `build_compares_registry_epoch`, `exact_generation_complete`; vectors
  `oci-inventory/mutation-retires-generation`,
  `oci-inventory/sealed-generation-stale-after-write`.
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

### OCI-18 Enabling a route does not advance the epoch

- **Requires.** A retiring apply requires that no enabled route serves the
  registry, and enabling a route is catalog-affecting, so a route enabled
  between a retiring plan and its apply voids the plan.
- **Code today.** The retiring guard exists: a planning blocker
  (`db/oci_gc/plan.rs:197-243`) and an apply guard
  (`db/oci_gc/retirement.rs:33-45`). Enabling a namespace or a route writes
  `registry_oci_namespaces` or `routes`, and neither statement touches the
  registry state row (`db/oci_namespaces.rs:644-663`, `db/topology.rs:3134`).
  The design page describes the guard and is silent on enabling.
- **Status.** confirmed.
- **Consequence.** A route enabled between a retiring plan and its apply
  does not void the plan. The apply's guard is the only check, and it is a
  read of tables the apply does not write.
- **Support.** `catalog_affecting_serialized`, `writer_defeats_apply`; the
  routeEnabled refusal of `Hub.Oci.Gc`; vector
  `oci-gc/retiring-run-requires-no-route`.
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

### OCI-20 Whether anything can start under the deletion fence is unexamined

- **Requires.** The deletion fence is taken only on a quiet registry: every
  upload session ended and holding no claim, the collection lock free, no
  collection run planned, and every repair plan executed or aborted. A
  repair plan is refused while the deletion is fenced or committed. An
  inventory build is not a blocker.
- **Code today.** `fence_statements`
  (`db/registry_delete_operation.rs:415-496`) requires epoch equality and no
  repositories, blobs, active sessions, applying or unexpired planned run,
  active repair, or existing fence; that much is confirmed. Whether a
  planned run past its expiry and not yet swept counts as planned, and
  whether a repair plan can be created while the fence is held, were not
  examined.
- **Status.** reported. The conditions of the fence statement were read; the
  two open questions were not.
- **Consequence.** A deleted registry accepts no statement but a late
  delete, so a run or a repair plan unfinished at the commit is unfinished
  for ever.
- **Support.** `Reached.shut`, `Reached.shut_ended`, `Reached.deleted_ended`,
  `Reached.deleted_stays_ended`, `Reached.can_quiesce`,
  `Reached.empty_registry_can_delete`, `planned_run`, `planned_strict`;
  vectors `registry-oci/fence-with-planned-run-strands-run`,
  `registry-oci/fence-with-planned-run-refused`,
  `registry-oci/fence-with-open-repair-refused`,
  `registry-oci/fence-with-open-session-refused`.
- **Kind.** lifetime.

### OCI-21 Whether a reservation records the session's uploaded bytes is unexamined

- **Requires.** A session's quota reservation records what the session
  uploaded: its bytes equal the session's uploaded count in every phase, so
  the blob row's insert and the ledger's commit name the same size and a
  finish is never refused over a size. The two conditions that can refuse an
  inserting finish are a held lock and a missing child.
- **Code today.** Not examined.
- **Status.** reported.
- **Consequence.** If the two counts can differ, a push that uploaded every
  byte is refused at its finish, or commits a charge that is not the blob's
  size.
- **Support.** `Reached.charged`, `Reached.charge_is_uploaded`,
  `Reached.commit_names_uploaded`, `finish_accepted`, `finish_requires`;
  vectors `registry-oci/charge-finish-commits-uploaded-bytes`,
  `registry-oci/charge-finish-with-missing-child-refused`,
  `registry-oci/charge-finish-under-lock-waits-for-run`.
- **Kind.** correctness.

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

- **Unique per-acquisition inventory lease tokens and per-instance collector
  identities (formerly `OCI-6`, confirmed).** `inventory_claim_token`
  (`svc/oci_inventory_controller.rs:1734-1739`) salts each acquisition's hash
  with a fresh UUIDv4 nonce, and `inventory_collector_identities`
  (`crates/hub/aos-hub-native/src/main.rs:2088`, `:2948-2959`) assigns each
  native or hybrid replica unique collector and seed identifiers
  (`superseded_refused`, `usable_empty_means_empty`).
