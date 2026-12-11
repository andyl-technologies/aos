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

### OCI-1 The lock and fence remain separate tables from oci_registry_state

- **Requires.** The collection lock and the deletion fence are columns of the
  registry state row. Every catalog-affecting writer advances the epoch with
  a statement that also requires both columns null; apply sets the lock on
  the same row and is refused while the fence is held.
- **Code today.** Lock-first `org_usage -> oci_registry_state` ordering and
  epoch advancement now cover purge-fence Begin, manifest deletion,
  `begin_oci_upload_session`, `begin_oci_publication_session`,
  `complete_oci_upload`, `mount_oci_repository_blob`, `abort_oci_publication`,
  manual tag CAS/delete, OCI admin mutations, repository bootstrap, and
  release projection (`db/oci.rs`, `db/oci_upload.rs`, `db/oci_publication.rs`,
  `db/oci_admin/mutation.rs`, `db/oci_release_projection.rs`,
  `db/oci_gc/purge_plan.rs`, `db/registry_delete_operation.rs`), and the
  lock-without-epoch-advance writers are closed (`OCI-2`, now conforming).
  The remaining gap is that the lock is still a separate table
  `oci_gc_registry_locks` (`db/schema.sql:2548-2552`) and the fence a row of
  `oci_registry_purge_fences` (`db/schema.sql:1748-1765`), while
  `oci_registry_state` holds only the epoch and charge counters
  (`db/schema.sql:1639-1647`), and apply (`db/oci_gc/plan.rs`) still inserts
  into `oci_gc_registry_locks` before updating `oci_registry_state`.
- **Status.** confirmed.
- **Consequence.** Catalog-affecting writers now serialize on
  `oci_registry_state` in `hubRank` order and advance `mutation_epoch`, while
  consolidating lock and fence columns onto `oci_registry_state` and locking
  `oci_registry_state` before `oci_gc_registry_locks` in GC apply remain open.
- **Support.** counterexample `stale_lock_deletes_tagged`;
  `writer_defeats_apply`, `apply_defeats_writer`, `Excl.reach`; vectors
  `oci-gc/unbacked-lock-check-deletes-tagged`,
  `oci-gc/backed-lock-check-refuses-tag-under-lock`,
  `registry-oci/fence-under-lock-refused`.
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

### OCI-14 Registry deletion blocks on active claims and staging cleanup, without a provider-write arrival-bound wait

- **Requires.** Registry deletion waits for write requests to settle before
  listing: an exact inventory generation begins under the fence with nothing
  in flight. The fence is released by a failed attempt with no condition.
- **Code today.** Purge-fence Begin locks and advances
  `oci_registry_state.mutation_epoch` first
  (`db/registry_delete_operation.rs`, `db/oci_gc/purge_plan.rs`,
  `db/oci_gc/remediation.rs`), guards against live leases, GC locks, and
  expired-plan sweeping (`OCI-20`, now conforming), and purge-fence Abort
  releases the fence unconditionally. Registry deletion readiness, final
  deletion, purge-fence acquisition, and empty-inventory completion now also
  block whenever active `oci_blob_claims`, pending `oci_upload_chunks` /
  staging cleanup, or non-terminal `direct_upload_sessions` /
  `native_direct_uploads` remain (`db/registry_delete_readiness.rs:534-540`,
  `db/registry_delete_operation.rs:477-489`, `db/registry_delete.rs`,
  `db/oci_gc/purge_plan.rs`, `db/oci_gc/inventory.rs`). The remaining gap is
  that empty-inventory completion still has no provider-side arrival-bound
  settlement wait for in-flight HTTP writes sent just before the fence took
  effect.
- **Status.** confirmed.
- **Consequence.** Unsettled upload chunks, staging cleanup, and active blob
  claims now block deletion and empty-inventory completion; a provider write
  dispatched before the fence that lands after listing empty still requires
  an arrival-bound wait.
- **Support.** counterexamples `unsettled_inventory_strands_object`,
  `unsettled_begin_seals_incomplete`; `deleted_leaves_nothing`,
  `fence_can_release`, `landed_from_flight`, `fenced_sends_nothing`,
  `exact_empty_means_empty`, `deleted_stays_empty`; vectors
  `oci-delete-registry/unsettled-inventory-strands-object`,
  `oci-delete-registry/late-write-blocks-inventory`,
  `registry-oci/unsettled-begin-seals-empty-generation`,
  `registry-oci/begin-with-request-in-flight-refused`.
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

- **Catalog-affecting OCI writers advance `mutation_epoch` under GC-lock and
  purge-fence guards (formerly `OCI-2`, confirmed).** Chunk append
  (`db/oci_upload.rs:472`), `begin_oci_upload` (`:145`),
  `direct_completion.rs`, `external_staging.rs`, and
  `oci_release_projection.rs:324-345` all advance
  `oci_registry_state.mutation_epoch` with both GC-lock and collecting
  purge-fence guards (`ordinary_classified`, `catalog_affecting_serialized`).
- **Completion-lease heartbeat and CAS-fenced takeover of expired completing
  uploads (formerly `OCI-5`, confirmed).**
  `renew_oci_upload_completion_lease` (`db/oci_upload.rs:949-982`) and
  `run_with_completion_lease_heartbeat` (`svc/oci/upload.rs:63-112`) keep
  live uploads renewed, and `takeover_expired_completing_oci_upload`
  (`db/oci_upload/recovery.rs:64`, wired into `svc/oci/upload.rs:1661`)
  performs CAS-fenced takeover via `resource_version` so another replica can
  settle an expired completing upload while fencing the prior holder
  (`renewed_blocks_fail`, `stale_claim_refused`, `completing_can_complete`).
- **Failed applying GC runs exit, unlock, and restore undispatched candidates
  to `active` (formerly `OCI-7` and `OCI-9`, confirmed).**
  `finalize_failed_oci_gc_generation` (`db/oci_gc/worker.rs:966`,
  `:1051-1295`) and `gc_candidate_restorable_sql` (`:2111-2145`) partition
  failed/cancelled applying candidates so undispatched candidates (zero
  attempts, never requeued, with no dispatched child actions) are restored to
  `'active'` in `oci_blobs` and `surface_objects` with intact quota
  accounting, while dispatched candidates remain removed with leak accounting
  (`applying_can_complete`, `finalize_accounts`,
  `oci-gc/undispatched-candidate-restored`; dispatch state is tracked on
  `oci_gc_placement_actions` while `'failed'` serves as the terminal dead
  action state).
- **Parent-manifest-before-child-blob GC dispatch ordering (formerly `OCI-10`,
  confirmed).** `gc_action_parent_confirmed_sql`
  (`db/oci_gc/worker.rs:2088-2106`) is enforced in
  `claim_oci_gc_placement_action` (`:280`, `:292-322`),
  `record_oci_gc_placement_action_success` (`:429`), and
  `active_oci_gc_placement_action_claim` (`:1858`), blocking child
  blob/config/manifest actions until every parent manifest action in the same
  run and placement is `confirmed_absent` (`Orderly.confirms`, `Inv.dispatch`).
- **Scoped committed quota reservation release on GC finalize (formerly
  `OCI-16`, confirmed).** `finalize_oci_gc_generation`
  (`db/oci_gc/worker.rs:862`) and `finalize_failed_oci_gc_generation`
  (`:1397`) release committed catalog reservations strictly for finalized
  deleted candidates of the current generation, preserving live and restored
  blobs' reservations (`finalize_returns`, `quota_joined`,
  `collectable_returned_exact`).
- **Pending placement actions removed atomically on plan cancel, expiry, or
  abandonment (formerly `OCI-19`, confirmed).** `cancel_oci_gc_plan`
  (`db/oci_gc/cancel.rs:65`, `:88-107`), `abort_expired_oci_gc_plans`
  (`db/oci_gc/worker.rs:1718`), and purge-fence / registry-delete abandonment
  delete pending `oci_gc_placement_actions` in the same checked batch as the
  unapplied plan transition (`Reached.job_can_always_end`).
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
