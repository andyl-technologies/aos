# Conformance: OCI registry

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

The documents under `docs/` were not consulted for this area.

### OCI-1 The lock and fence are tested by reads of other tables

- **Requires.** The collection lock and the deletion fence are columns of the
  registry state row. Every catalog-affecting writer advances the epoch with
  a statement that also requires both columns null; apply sets the lock on
  the same row.
- **Code today.** Writers test the lock and the fence with `NOT EXISTS`
  subqueries on separate tables inside the epoch statement
  (`crates/hub/aos-hub-db/src/db/oci_upload.rs:248-258`).
- **Status.** confirmed for the writer side. Whether the apply statement also
  updates the state row, which would make the two conflict anyway, was not
  examined.
- **Consequence.** If they do not conflict: a tag is written naming a digest
  whose row and object a concurrent run then deletes.
- **Support.** counterexample `stale_lock_deletes_tagged`;
  `writer_defeats_apply`, `apply_defeats_writer`.
- **Kind.** correctness.

### OCI-2 Writers that check the lock and do not advance the epoch

- **Requires.** Two classes of writer and no third: one compares the lock and
  fence and advances the epoch; the other does neither and is proved
  harmless.
- **Code today.** Chunk append checks the lock and fence without advancing
  the epoch (`oci_upload.rs`, about lines 463-475). The release projection
  checks the collection lock and not the deletion fence
  (`crates/hub/aos-hub-db/src/db/oci_release_projection.rs:327-353`). The
  admin `mutation_epoch_statement` checks both
  (`crates/hub/aos-hub-db/src/db/oci_admin/mutation.rs:1332-1343`).
- **Status.** confirmed.
- **Consequence.** A writer that checks and does not advance is refused
  during an apply and does not invalidate a plan captured before it, which is
  the wrong half. The specification makes chunk append quiet and the
  projection catalog-affecting.
- **Support.** `ordinary_classified`, `quiet_keeps_applicable`.
- **Kind.** correctness.

### OCI-3 The planner stamps rows unreferenced on its own

- **Requires.** `unreferenced_since` is written only by the step that removes
  a row's last root or inserts an unrooted row, and cleared by the step that
  adds a root.
- **Code today.** The planner reconciles with a standalone
  `UPDATE oci_blobs SET unreferenced_since = ...`
  (`crates/hub/aos-hub-db/src/db/oci_gc/plan.rs:1574-1626`).
- **Status.** confirmed.
- **Consequence.** A tagged manifest can carry a stale stamp, so after it is
  untagged a run tombstones it at once and the grace period is skipped.
- **Support.** counterexample `standalone_stamp_skips_grace`;
  `drop_restarts_grace`, `apply_waits_for_grace`.
- **Kind.** correctness.

### OCI-4 Manifest delete checks roots in one repository

- **Requires.** Deleting a manifest from a repository checks tags and release
  roots registry-wide before stamping the shared blob row.
- **Code today.** `delete_oci_repository_manifest` checks tags and release
  roots for the same `repository_id`
  (`crates/hub/aos-hub-db/src/db/oci_publication.rs:1628` onward).
- **Status.** confirmed.
- **Consequence.** A digest another repository still tags is stamped
  unreferenced and becomes a collection candidate.
- **Support.** counterexample `same_repository_check_stamps_tagged`;
  `stamped_has_no_root`.
- **Kind.** correctness.

### OCI-5 The completion claim is not renewed

- **Requires.** The holder of an upload's completion claim renews it; the
  claim is fenced by a claim number and can be taken over after expiry.
- **Code today.** `COMPLETION_LEASE_SECONDS = 15 * 60`
  (`crates/hub/aos-hub-service/src/oci/upload.rs:62`, `:1531`;
  `crates/hub/aos-hub-service/src/oci/upload/manifest.rs:513`, `:540`). No
  renewal path was found; the search was not exhaustive.
- **Status.** confirmed for the constant; reported for the absence of
  renewal.
- **Consequence.** Every push whose completion takes longer than 15 minutes
  is failed by the sweeper after its object was written.
- **Support.** counterexample `unrenewed_long_push_fails`;
  `renewed_blocks_fail`, `completing_can_complete`.
- **Kind.** lifetime.

### OCI-6 The inventory lease token is derived, not unique

- **Requires.** The inventory lease token is unique per acquisition.
- **Code today.** The token is a hash of a fixed label, a seed, and the
  placement identifier
  (`crates/hub/aos-hub-service/src/oci_inventory_controller.rs:1732-1736`):
  the same for every acquisition of a placement by a process with that seed.
  How the seed is chosen per replica was not examined.
- **Status.** confirmed.
- **Consequence.** A stalled builder seals another builder's empty
  generation; the generation is complete, current, and lists nothing.
  Registry deletion relies on "empty means empty".
- **Support.** counterexample `derived_token_seals_incomplete`;
  `superseded_refused`, `usable_empty_means_empty`.
- **Kind.** correctness.

### OCI-7 An applying collection run has no exit

- **Requires.** An action that can never succeed is recorded dead, and a run
  finalizes once every action is terminal. A candidate with no recorded
  delete request is made active again; one with a dead action after a request
  is removed and its object recorded as leaked for repair.
- **Code today.** Cancel refuses an applying run
  (`crates/hub/aos-hub-db/src/db/oci_gc/cancel.rs:114-120`). What physical
  recovery does when an action can never succeed was not examined.
- **Status.** confirmed for the cancel refusal.
- **Consequence.** The run holds the registry lock forever and every writer
  is refused. See [CO-5](coordination.md#co-5-the-oci-collection-lock-has-no-expiry).
- **Support.** counterexamples `rigid_stuck`, `rigid_blocks_writers`;
  `applying_can_complete`, `can_unlock`, `finalize_accounts`.
- **Kind.** lifetime.

### OCI-8 Repair plans are never executed

- **Requires.** An untracked-object repair plan is applied under epoch
  equality with no lock or fence held, its deletes run as jobs, and it always
  reaches an executed state.
- **Code today.** The repair executor functions have no caller outside
  `crates/hub/aos-hub-db/src/db/oci_gc/`.
- **Status.** confirmed (by search, not by reading every caller).
- **Consequence.** Untracked objects, including those OCI-7's exit records as
  leaked, are never reclaimed.
- **Support.** `applying_can_execute`, `mutation_voids_plan`,
  `untracked_is_repairable`.
- **Kind.** lifetime.

Requirements whose current code behavior was not examined. Each is
**reported**; establish what the code does before planning work.

| Item | Requires | Support | Kind |
| --- | --- | --- | --- |
| OCI-9 | `tombstoned` (no delete request recorded, restorable) and `deleting` (a request is recorded and may arrive at any time) are different states, and the delete request is recorded before it is sent. | `finalize_accounts` | correctness |
| OCI-10 | A child's delete request is recorded only when every catalogued manifest naming it is already `deleting`. | the `parentKept` refusal | correctness |
| OCI-11 | A pusher always writes the canonical object under its own claim and never adopts bytes it finds at the key. | `pushed_present` | correctness |
| OCI-12 | Deletes are conditional on the upload version, and a provider that ignores the condition is not deleted from. | `conditional_delete_exact`, `ignored_condition_deletes_replacement` | correctness |
| OCI-13 | Staging records the intent before the write, and cleans up only a known outcome. | `cleaned_leaves_nothing`, `chunks_can_clean` | lifetime |
| OCI-14 | Registry deletion waits for write intents to settle before listing; the fence is released by `fail` with no condition. | `unsettled_inventory_strands_object`, `deleted_leaves_nothing`, `fence_can_release` | correctness |
| OCI-15 | Inventory pages are appended, and the generation sealed, only at the epoch it began at; it is used only while that epoch is current. | `usable_exact`, `mutation_retires_generation` | correctness |
| OCI-16 | One committed quota reservation per digest, backed by a unique index; every transition names the phase it leaves. | `conservation`, `charged_once`, `release_once` | correctness |
| OCI-17 | Release and channel tags are immutable to manual writers; every tag change writes its history row in the same transaction. | `release_tag_final`, `move_writes_history` | correctness |
| OCI-18 | A retiring apply requires that no enabled route serves the registry, and enabling a route is catalog-affecting. | the `routeEnabled` refusal | correctness |

Constants: the plan lifetime of 15 minutes is confirmed
(`crates/hub/aos-hub-db/src/db/oci_gc/mod.rs:69`). The action claim of 3600
seconds, 8 attempts, and 30 second base backoff are reported. The 60 second
completion heartbeat, the backoff cap, 24 claims, and 30 day retention are
proposals. Two column names in the specification's state row,
`gc_run_id` and `purge_operation_id`, and the table names used for repair
plans and deletion operations, are the specification's and were not checked
against the schema.
