# Conformance: publication

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

Paths are abbreviated: `DB/` is `crates/hub/aos-hub-db/src/db/`, `SVC/` is
`crates/hub/aos-hub-service/src/`, `NATIVE/` is
`crates/hub/aos-hub-native/src/`, and `WORKER/` is
`crates/hub/aos-hub-worker/src/`. After its first mention in an entry a file
is cited by its last component.

## Write authority

### PUB-A1 Persisted write-authority generation floors are enforced in SQL and pre-write checks, while physical store-side generation floors remain open

- **Requires.** Confirming a new writer requires a recorded fence of every
  placement at the new generation: each store refuses writes stamped with an
  older generation. This needs a `fenced_generation` column and a store-side
  floor per placement.
- **Code today.** `confirm_surface_write_authority_inner`
  (`DB/queries/runtime/coordination_mutations.rs:1378-1507`) fences active
  DB-side writers before confirming promotion, monotonic per-authority
  `write_authority_fenced_generation:<authority_id>` floors are now persisted
  in `instance_config` (`DB/publication_restore.rs:45`, `snapshot/json.rs:119`),
  `record_surface_write_authority_fence` (`coordination_mutations.rs:1541`)
  and `confirm_surface_write_authority_after_fence` / `_with_audit` (`:1758`,
  `:1793`) are wired into both colocated topology reconciliation
  (`SVC/topology_probe.rs:2864-2870`) and `report_write_authority` RPCs
  (`SVC/service/operations/runtime/coordination_mutations.rs:605-614`), and
  `verify_surface_write_authority_generation_floor`
  (`coordination_mutations.rs:1635`) is checked before physical publication
  object and pointer storage writes
  (`SVC/service/operations/caches/uploads_mutations_upload_cache_object.rs:1079`,
  `:1257`). The remaining gap is that physical external object stores
  (S3/R2/LocalFs) themselves still enforce no native store-side generation
  floor per placement.
- **Status.** confirmed.
- **Consequence.** SQL write-authority confirmation now requires a persisted
  generation fence and Hub writers verify the generation floor before
  dispatching physical publication writes, while an already-dispatched raw
  store write admitted under an older generation still has no store-side
  floor in the physical bucket to reject it.
- **Support.** `land_only_at_observed`, `superseded_write_refused`,
  `one_writer_per_generation`; counterexample `unfenced_confirm_two_writers`;
  vectors `write-authority/confirm-without-fence-refused`,
  `write-authority/promotion-fences-old-writer`.
- **Kind.** correctness.

## Manifest session

### PUB-M2 Append and seal consult the clock

- **Requires.** Append and seal do not consult the clock: a holder whose
  lease ran out but was not taken over may continue. Safety comes from the
  epoch.
- **Code today.** Append and seal require `lease_expires_at > now` in Rust
  and SQL (`publication_manifest_batch.rs:262-266`, `:313`, `:373-375`,
  `:401`); a retry of an accepted chunk skips the clock.
- **Status.** confirmed.
- **Consequence.** A holder nobody superseded is refused, which costs
  liveness and makes safety read as if it depended on clocks.
- **Support.** `stale_token_refused`, `retry_exact`, `can_seal`.
- **Kind.** design change.

### PUB-M3 The same manifest under a new generation is rejected

- **Requires.** A session is keyed by generation only; the same manifest
  under a new generation is allowed.
- **Code today.** `registry_publications` has
  `UNIQUE(registry_id, manifest_digest)` (`DB/schema.sql:1125-1126`), begin
  looks up by generation only (`publication_manifest.rs:218-221`), and the
  create INSERT has no conflict clause. Rows are never deleted. The mirror
  driver's generation hashes the manifest digest with the parent.
- **Status.** confirmed.
- **Consequence.** Republishing identical content against a new head fails,
  including after a failed or retired publication.
- **Support.** `generation_binds_manifest`; vector
  `publication-manifest/generation-reused-with-other-manifest-refused`.
- **Kind.** lifetime.

## Publication

### PUB-P8 A failed publication is resumed in place

- **Requires.** A failed publication only moves to retired; a retry is a new
  publication against the current head. This removes a feature.
- **Code today.** `retry_failed_registry_publication`
  (`DB/queries/registries/configuration_mutations_record_registry_publication_object_presence.rs:1211-1252`)
  now clears `pending_publication_id` and advances `resource_version` on the
  watermark (`:1238-1246`), so a retry no longer leaves stale pending
  watermarks. The remaining gap is that it still moves a `failed`
  publication back to `preparing` in place instead of retiring it and
  requiring a new publication against the current head.
- **Status.** confirmed.
- **Consequence.** With PUB-P2 in place a failed publication has had its
  pointers restored and its token revoked; resuming it would need a second
  fence design for the same id.
- **Support.** `over_stays`, `finished_never_head`, `recovery_step_once`.
- **Kind.** design change.

## Index and snapshots

### PUB-I3 Snapshot build and completion share one batch

- **Requires.** Artifact snapshots may be built across transactions, with
  exits for `building` and `failed` and one complete snapshot per release.
- **Code today.** Build and completion share one `checked_batch`
  (`index_helpers.rs:587-634`, `:901`); no code writes `failed`. The
  statements are unchecked, so a completion UPDATE matching no row would
  leave a durable `building` row.
- **Status.** confirmed.
- **Consequence.** A `building` row left by an unmatched completion has no
  exit in the code.
- **Support.** `building_can_end`, `failed_can_be_pruned`,
  `one_complete_per_release`; vector
  `index/snapshot-completes-once-per-release`.
- **Kind.** design change.

## Channels and the release chain

### PUB-C1 Both channel producers enforce monotonic floors, but floors remain in a separate table without a channel resource version

- **Requires.** Both channel producers go through one `advance`: a
  compare-and-swap on the channel row that requires the target at or above
  the floor and attested by the verified index, and sets the floor to the
  target. The floor moves onto the channel row. A ledger advance is one
  transaction with the channel's advance.
- **Code today.** Both the indexer (`DB/queries/releases/channels_helpers.rs`)
  and `advance_release_channel` (`DB/release_publication.rs:761`) now enforce
  monotonic `channel_floors`, snapshot replacement preserves ledger-advanced
  channels rather than deactivating them, and channel inserts serialize on
  the registry row. The remaining gap is that the floor still lives in
  `channel_floors` rather than on `channels` with a `resource_version`
  compare-and-swap.
- **Status.** confirmed.
- **Consequence.** Ledger advances can no longer regress below the rollback
  floor or be wiped by snapshot indexing, while unifying both producers onto
  one versioned channel row remains a schema cleanup.
- **Support.** `frontier_never_regresses`, `advance_one_winner`,
  `never_backward`; counterexample `unsynchronized_ledger_goes_below_floor`;
  vectors `channel/ledger-rollback-below-floor-refused`,
  `channel/both-producers-share-one-transition`,
  `registry/ledger-advance-moves-channel-in-one-transaction`.
- **Kind.** correctness.

### PUB-C2 Ledger advance requires a fresh indexed release, but not explicit per-channel attestation

- **Requires.** A channel advance, from either producer, names a release the
  verified index attests. If the release chain produces the signed content,
  the signed channel statement is published and indexed first, then the
  channel advances.
- **Code today.** `advance_release_channel` (`DB/release_publication.rs:761`)
  now fails closed whenever `registry_index.state != 'fresh'` and requires
  the target release to exist in the fresh verified index alongside
  `CHANNEL_ADVANCE_EVIDENCE`. The remaining gap is that it checks release
  existence in the fresh index rather than an explicit per-channel signed
  attestation row ([PUB-H2](#pub-h2-no-rule-for-forgetting-channel-attestations)).
- **Status.** confirmed.
- **Consequence.** Advances against stale or unindexed releases are refused,
  but per-channel signed attestation binding remains open with `PUB-H2`.
- **Support.** `frontier_attested`, `unattested_refused`; vectors
  `channel/unattested-target-refused`,
  `registry/attest-needs-a-fresh-index`.
- **Kind.** correctness.

### PUB-H1 Ledger generation and timestamp version are read from the rows

- **Requires.** The ledger generation and the timestamp version are explicit
  counters (`channels.ledger_generation`,
  `registry_publication_state.timestamp_version`), compared and incremented
  in the advance and timestamp statements. A ledger or timestamp row may be
  pruned unless it is the newest or pinned.
- **Code today.** Both are read from the rows (`MAX(new_generation)`,
  `MAX(timestamp_version) + 1`, `release_publication.rs:769-771`, `:60-61`),
  and nothing prunes either table.
- **Status.** confirmed for the two reads; reported for the absence of
  pruning.
- **Consequence.** The tables grow for the life of the registry. With the
  numbers read from the rows, deleting a row would reuse a generation, or
  with the unique key stop every later advance.
- **Support.** `simulates`, `prune_keeps_verdicts`, `prune_keeps_counters`,
  `ledger_can_be_pruned_to_pins`, `timestamps_can_be_pruned_to_pins`;
  counterexamples `length_counter_reuses_generation`,
  `length_counter_with_key_wedges`; vectors
  `release-history/advance-after-prune-does-not-reuse-generation`,
  `release-history/prune-old-ledger-row-keeps-generation`.
- **Kind.** lifetime.

### PUB-H2 No rule for forgetting channel attestations

- **Requires.** A channel attestation is forgotten only strictly below the
  floor and never the frontier's.
- **Code today.** Not examined.
- **Status.** reported.
- **Consequence.** A prune by age would refuse an advance that was allowed,
  or leave a frontier the verified index no longer attests.
- **Support.** `forget_keeps_verdicts`, `can_forget_all_stale`;
  counterexamples `forget_by_age_changes_verdict`,
  `forget_by_age_orphans_frontier`; vectors
  `release-history/channel-forget-above-floor-refused`,
  `release-history/channel-forget-frontier-refused`.
- **Kind.** lifetime.

## Mirror imports

### PUB-X2 Uncommitted mirror import abort deletes SQL rows without store object cleanup

- **Requires.** Any uncommitted import row can be aborted without the pin
  check; its store objects are removed before the row.
- **Code today.** `abort_uncommitted_mirror_import`
  (`DB/mirror_imports.rs:675`) is now restricted to pre-publish states and
  wired into hybrid mirror admission drift recovery, so stale uncommitted
  rows can be cleared without blocking registry deletion. The remaining gap
  is that abort deletes only the SQL row without removing already-written
  staging/destination store objects first.
- **Status.** confirmed.
- **Consequence.** Stale pre-publish import rows no longer deadlock registry
  deletion, but aborting after partial store writes can leave unreferenced
  stage bytes behind.
- **Support.** `can_clear_row`, `can_delete_registry`, `nothing_left_behind`,
  `stale_pins_block_progress`; counterexample `no_abort_stuck`; vector
  `mirror-import/stale-pins-abort-then-delete`.
- **Kind.** lifetime.

### PUB-X3 Mirror unknown-outcome settlement awaits a qualified arrival bound

- **Requires.** A mirror store effect whose reply was lost settles by a
  read-back under the per-key guard.
- **Code today.** `settle_unknown_by_readback_at`, monotonic attempt stamps
  (`EFF-3`, now conforming), and DO alarm recovery are wired into
  `HybridObjectGuard` and `external.rs`
  ([EFF-1](effects.md#eff-1-automatic-unknown-settlement-is-wired-with-attempt-stamps-awaiting-a-qualified-arrival-bound),
  [EFF-4](effects.md#eff-4-dispatch-marks-are-wired-in-hybridobjectguard-and-externalrs-with-deterministic-operation-ids)).
  The remaining gap is the provider arrival-bound dependency tracked under
  [EFF-2](effects.md#eff-2-settlement-needs-an-established-bound-on-late-arrival).
- **Status.** confirmed.
- **Consequence.** Mirror unknown outcomes now have an automated
  attempt-stamped readback and undispatched settlement path, while full
  soundness against unbounded late arrivals awaits `EFF-2`.
- **Support.** `unknown_blocks_everything`, `can_clear_row`,
  `mirror_simulates_guard`, `settle_clears_fence`, `lost_reply_performed`;
  vector `mirror-import/unknown-outcome-settles`.
- **Kind.** lifetime.

### PUB-X4 Stage cleanup is not part of retiring an import

- **Requires.** Retiring an import deletes its stage object in the same
  step.
- **Code today.** Stage cleanup is a `wait_until` started at the
  acknowledgement, just before the row delete
  (`WORKER/mirror_import/runtime.rs:447-472`); nothing re-drives it.
- **Status.** confirmed.
- **Consequence.** A cleanup that fails leaves a stage object no row names.
- **Support.** `nothing_left_behind`; vector
  `mirror-import/lost-publish-then-abort-leaves-nothing`.
- **Kind.** lifetime.

## The registry as one machine

### PUB-J2 Index blocking is narrowed to writing_pointers, without a dedicated slot-busy flag column

- **Requires.** The index row's busy flag is the pointer slot: set in the
  transaction that takes the slot and cleared in the one that frees it. An
  index may be installed while publications are only preparing.
- **Code today.** `registry_index_mutation_guard` now blocks only
  `writing_pointers` publications (not `preparing`), and
  `advance_registry_publication` / `advance_registry_publication_fenced`
  (`DB/queries/registries/configuration_mutations_registry_publication_class_is_complete.rs:244`,
  `:274`) lock the registry row and batch begin/finalize pointer advances
  atomically. The remaining gap is that there is no dedicated pointer-slot
  busy column shared between the publication state and index state rows.
- **Status.** confirmed.
- **Consequence.** A `preparing` publication no longer blocks index installs,
  and `writing_pointers` transitions serialize on the registry row.
- **Support.** `nothing_partial_discoverable`, `busy_refused`; vectors
  `registry/index-waits-for-the-pointer-slot`,
  `index/publication-in-progress-blocks-install`.
- **Kind.** lifetime.

### PUB-J4 Sibling pointer advances are blocked during releasing stages, but freeze still leaves the publication in preparing

- **Requires.** Freezing a stage is one transaction with opening the pointer
  phase of its publication, so a releasing stage's publication holds the
  slot against the current head. A publication bound to a stage opens its
  pointer phase only through the freeze.
- **Code today.** `advance_registry_publication` /
  `advance_registry_publication_fenced`
  (`DB/queries/registries/configuration_mutations_registry_publication_class_is_complete.rs:244`,
  `:274`) now block unstaged sibling publications from entering
  `writing_pointers` while a pre-commit `'releasing'` staged release is
  active, preventing a sibling from overtaking the frozen stage. The
  remaining gap is that `begin_staged_release_finalization`
  (`DB/staged_releases.rs`) still leaves the stage's own publication in
  `'preparing'` rather than taking the pointer slot in the freeze batch
  itself.
- **Status.** confirmed.
- **Consequence.** Unstaged siblings can no longer commit past a frozen
  releasing stage, though unifying the freeze and pointer-slot acquisition
  into one transaction remains open.
- **Support.** `frozen_holds_slot`, `frozen_stage_can_release`,
  `frozen_publication_cannot_fail`, `stale_parent_cannot_open`;
  counterexample `frozen_before_slot_strands_stage`; vectors
  `registry/stage-freeze-takes-the-pointer-slot`,
  `registry/stale-sibling-cannot-overtake-frozen-stage`,
  `registry/stage-publication-opens-only-through-freeze`.
- **Kind.** lifetime.

## Retention and placements

### PUB-U1 Publication generations are not drawn from a counter

- **Requires.** `registry_publication_state.next_generation`: creating a
  publication requires its generation at or above the counter and advances
  the counter past it, so the id of a pruned publication is never used
  again.
- **Code today.** Publication rows are never deleted, so the unique key on
  the row is enough today. The counter is needed with PUB-U2.
- **Status.** reported.
- **Consequence.** Once rows are pruned, a retired id could be created again
  and become the head, and every record naming the id would name two
  publications.
- **Support.** `pruned_never_reused`, `finished_never_head`,
  `used_id_refused`; counterexample `unminted_id_is_reused`; vectors
  `publication-upkeep/pruned-id-is-not-reused`,
  `registry-upkeep/pruned-id-is-not-reused`.
- **Kind.** design change.

### PUB-U2 Nothing prunes publications

- **Requires.** A retired publication is pruned by rule: its pin count is
  zero, no watermark is pending for it, no catch-up is installing it, and
  every restore slot naming it is dead. The prune deletes the row with its
  declarations and presence records and clears the dead watermark fields
  that name it.
- **Code today.** Nothing prunes publications.
- **Status.** reported.
- **Consequence.** Publication rows, declarations, and presence records grow
  for the life of the registry.
- **Support.** `prune_spares`, `prune_keeps_live_watermarks`,
  `retired_can_be_pruned`, `finished_can_be_pruned`; counterexample
  `prune_by_state_strands_restore`; vectors
  `publication-upkeep/prune-retired-publication`,
  `publication-upkeep/prune-waits-for-live-restore`.
- **Kind.** lifetime.

### PUB-U3 A prune must read every reference to the publication

- **Requires.** In the registry a publication is pinned by the rows that
  name it: the head, the stage, retained channel attestations, retained
  timestamp rows, retained ledger rows' bundles, and snapshots. Every
  transaction that writes such a reference locks the publication row first,
  and a bundle or timestamp names a publication whose row exists. This needs
  `release_bundles.publication_id`, `channel_attestations.publication_id`,
  `channel_floors.ledger_generation`, and snapshot rows with publication,
  generation, and version.
- **Code today.** Not examined; nothing prunes publications (PUB-U2).
- **Status.** reported.
- **Consequence.** A prune written from the publication tables alone deletes
  the source publication of the channel floor's release, or the publication a
  stage is bound to.
- **Support.** `references_resolve`, `referenced_row_survives`,
  `prune_is_upkeep_prune`, `unreferenced_can_be_pruned`; counterexamples
  `prune_by_state_loses_floor_source`,
  `prune_by_state_loses_stage_publication`; vectors
  `registry-upkeep/floor-attestation-pins-its-publication`,
  `registry-upkeep/stage-pins-its-publication`,
  `registry-upkeep/bundle-and-timestamp-need-the-publication-row`.
- **Kind.** correctness.

### PUB-U4 A placement outside the required set has no catch-up path

- **Requires.** A placement that does not serve the head catches up through
  its own watermark, objects first: an object is recorded after read-back,
  the catch-up begins only when the placement holds every object the head
  declares, and it never touches a placement a pointer phase is working on.
  This needs `registry_placement_object_copies` and a catch-up publication
  id and effect status on the watermark.
- **Code today.** Not searched for an equivalent.
- **Status.** reported.
- **Consequence.** A placement left out of one required set stays dark until
  a later publisher requires it; a catch-up that writes pointers before the
  objects serves pointers that lead to nothing.
- **Support.** `served_has_everything`, `can_catch_up`,
  `catching_blocks_advance`; counterexample `pointers_before_objects`;
  vectors `publication-upkeep/catch-up-objects-then-pointers`,
  `publication-upkeep/catch-up-waits-for-pointer-phase`.
- **Kind.** lifetime.

### PUB-L1 Placement deletion guards sole live copies, but lacks an attach/drain/remove lifecycle

- **Requires.** `registry_placements.state` is `attached`, `draining`, or
  `removed`. A new publication requires only attached placements that serve
  the head. A drain is refused for the effective writer and for the last
  placement reads are routed to. A removal is refused while an unfinished
  publication requires the placement, while anything is in progress on its
  watermark, or while it holds the only attached copy of an object of the
  head or of a pinned publication. A removed id is never attached again.
- **Code today.** `delete_surface_placement`
  (`DB/queries/topology/placements_mutations_apply_snapshot_from_placement.rs:1547`)
  forbids direct deletion of `'active'` placements (`RUN-9` / `RUN-17`, now
  conforming), locks the owning surface row before evaluating
  `SOLE_LIVE_COPY_DRAIN_GUARD` with `MAX_COPY_VERIFICATION_AGE_SECS` sibling
  freshness, removes the `desired_state = 'offline'` bypass, and protects
  objects of pinned `'retired'` publications, while
  `PlacementDrainController` (`SVC/placement_scan.rs:1294-1460`,
  `NATIVE/serve_cmd.rs:764`) replicates draining placements with SHA-256
  verification and fenced copy commits. The remaining gap is that placements
  still have no full `attached` / `draining` / `removed` lifecycle state
  machine enforcing catch-up before require and no placement-ID non-reuse
  guard.
- **Status.** confirmed.
- **Consequence.** Concurrent deletion of the last two placements and
  offline-bypass destruction of live or pinned-retired copies are closed,
  while formal catch-up-before-require and non-reuse lifecycle rules remain
  open.
- **Support.** `served_is_stored`, `never_lost`, `create_requires_caught_up`,
  `remove_spares`, `removed_stays`, `attached_can_become_eligible`,
  `draining_can_be_removed`; counterexamples `required_before_caught_up`,
  `last_copy_removed`, `reused_id_inherits_records`; vectors
  `registry-placements/new-placement-catches-up-before-it-is-required`,
  `registry-placements/remove-refuses-the-last-copy-until-it-is-relocated`,
  `registry-placements/removed-id-is-not-attached-again`.
- **Kind.** correctness.

## Restore and rollout

### PUB-D1 Publication steps are incarnation-fenced and post-restore reconciliation retires stranded rows, while automated external-store discovery remains open

- **Requires.** Every publication transaction names the caller's
  incarnation and every publication row carries the incarnation that created
  it. A restore mints a new incarnation and enters reconciliation, which
  fails every `preparing` and `writing_pointers` row, frees the slot, sets
  each watermark to the head exactly where the store holds the head's
  pointers and to nothing elsewhere, and raises the generation counter above
  every generation a store names. Flooring the epoch is not enough: the
  restored epoch reissues numbers issued after the capture.
- **Code today.** In-flight publications now record their creation
  incarnation in `instance_config` (`publication_incarnation:<publication_id>`,
  `DB/publication_restore.rs:25`, `:38`, `:160`), enforced in SQL across
  object presence (`configuration_mutations_record_registry_publication_object_presence.rs:1570`,
  `:1685`), pointer advances (`configuration_mutations_registry_publication_class_is_complete.rs:302`),
  fail/abort (`:628`, `:753`), commit (`:907`), and pointer fence
  verification (`:1325`). `format_incarnation_publish_lease_token` /
  `incarnation_publish_lease_token` (`publication_restore.rs:62`, `:148`)
  thread `inc:<incarnation>:<holder>` tokens through `publish_lease.rs`,
  pointer transitions, commits, mirror sync, and seed publication.
  `reconcile_post_restore` (`DB/restore_fencing.rs:1052`) drives
  `append_whole_registry_restore_reconciliation_statements`
  (`publication_restore.rs:188`), which fails every stranded `preparing` /
  `writing_pointers` publication, bumps `mutation_version`, clears
  `publication_incarnation:*`, drops manifest sessions, clears pending
  watermarks, validates `current_publication_id`, sets placement watermarks
  from `RegistryPostRestoreEvidence::placements_holding_head`, and raises
  `next_ordinal` above `external_publication_ordinal_floor`. The remaining
  gap is automated discovery of external store heads, watermarks, and
  ordinal floors directly from physical stores rather than caller-supplied
  `RegistryPostRestoreEvidence` ([LIFE-17](lifecycle.md#life-17-post-restore-reconciliation-applies-external-evidence-atomically-while-automated-external-store-discovery-remains-open)).
- **Status.** confirmed.
- **Consequence.** Pre-restore lease tokens and in-flight publications can
  no longer advance or commit after a restore, while assembling placement
  watermarks and ordinal floors still depends on caller-supplied evidence
  rather than automated store scanning.
- **Support.** `restored_rows_are_stale`, `stale_lineage_refused`,
  `stale_incarnation_refused`, `head_moves_only_by_fenced_commit`,
  `reconciled_serves_held_head`, `can_leave_reconciliation`; counterexamples
  `unreconciled_restore_commits_over_newer_head`,
  `incarnation_blind_token_accepted`,
  `unfloored_generation_verifies_old_pointers`; vectors
  `publication-restore/restored-writing-publication-cannot-commit`,
  `publication-restore/pre-restore-token-refused`,
  `publication-restore/generation-floor-after-restore`.
- **Kind.** correctness.

### PUB-D2 Whole-registry post-restore reconciliation covers publications, index builds, stages, and watermarks, while channel-floor/offset receipts and mirror rebuilds remain open

- **Requires.** Every registry and import transaction names the caller's
  incarnation; a restore enters reconciling mode, in which nothing commits.
  One pass retires every unfinished publication and drops its session, sets
  watermarks from the stores, rebuilds the authority row from a confirmation
  receipt with no effective writer until the ordinary fence and confirm,
  raises the index generation, the channel floor, and the ledger and
  timestamp numbers to receipts kept outside the database, returns a frozen
  stage whose publication is lost to draft, and rebuilds the import row from
  the store. This needs the receipts, `ledger_generation_offset`,
  `timestamp_version_offset`, and a mode and incarnation guard row locked by
  every registry and mirror transaction.
- **Code today.** `Database::reconcile_post_restore`
  (`DB/restore_fencing.rs:1052`) now invokes
  `append_whole_registry_restore_reconciliation_statements`
  (`DB/publication_restore.rs:188`), which atomically fails stranded
  `preparing` / `writing_pointers` publications, drops manifest sessions,
  clears pending watermarks, fails active `registry_index_build_heads`,
  returns stranded `releasing` staged releases to `draft`, verifies or
  clears `current_publication_id`, sets placement watermarks from
  `RegistryPostRestoreEvidence::placements_holding_head`, raises
  `registry_index.generation` above `external_index_generation_floor`
  (marking the index `'stale'`), raises `next_ordinal` above
  `external_publication_ordinal_floor`, and resets `surface_write_authorities`
  to `'pending'` above `external_write_authority_generation_floor`. The
  remaining gaps are external channel-floor receipts,
  `ledger_generation_offset` / `timestamp_version_offset` recovery,
  mirror-import row rebuilds from external stores, and automated
  external-receipt discovery.
- **Status.** confirmed.
- **Consequence.** Publications, manifest sessions, index builds, releasing
  stages, watermarks, index/ordinal floors, and write authority now reconcile
  atomically on restore, while channel floors, ledger/timestamp offsets, and
  mirror-import rows still require out-of-SQL receipt recovery.
- **Support.** `serving_invariant`, `published_survives_restore`,
  `seen_never_backward_run`, `frontier_not_below_seen_floor`,
  `one_writer_per_generation`, `reconcile_leaves_nothing_inflight`,
  `retired_stage_is_draft`; counterexamples
  `floor_restored_backward_offers_older_release`,
  `unfloored_index_reissues_generation`,
  `unreconciled_authority_admits_second_writer`; vectors
  `registry-restore/channel-floor-does-not-go-back`,
  `registry-restore/index-generation-raised-and-rebuilt`,
  `registry-restore/writer-reconfirmed-above-store-floors`.
- **Kind.** correctness.

### PUB-V1 Publication rows carry no format version

- **Requires.** A publication row carries a format version. Creating one
  needs every registered release to accept the version; every step naming a
  publication, including abort, expiry, and recovery, needs the acting
  replica's release to accept its format; a refusal changes nothing; and a
  release cannot register while a publication it cannot read is unfinished.
- **Code today.** Not examined.
- **Status.** reported.
- **Consequence.** A replica that reads a row under an older encoding commits
  a publication while a required placement never received its pointers.
- **Support.** `unknown_format_refused`, `refusal_changes_nothing`,
  `unfinished_readable`, `can_finish`; counterexample
  `blind_replica_commits_short`; vectors
  `publication-rollout/commit-reads-every-required-placement`,
  `publication-rollout/replica-refuses-format-it-cannot-read`.
- **Kind.** correctness.

### PUB-V2 The other registry rows carry no format version

- **Requires.** Every row kind (publication, manifest, authority, index,
  channel, release, stage, mirror) has a `format_version`. A replica takes a
  transaction only if its release reads every row it touches; publication
  and session rows are stamped at create and never rewritten; the per-registry
  rows change format only by a migration to a format every registered release
  reads; a release registers only if it reads every format in use. This needs
  a rollout guard row with the registered releases and the formats in use per
  kind.
- **Code today.** Not examined.
- **Status.** reported.
- **Consequence.** A replica whose registration was removed, or that does not
  read the channel row's format, moves a channel back to an older release.
- **Support.** `live_row_readable`, `join_reads_every_live_row`,
  `registered_can_act`, `format_never_rewritten`; counterexample
  `zombie_replica_lowers_channel_floor`; vectors
  `registry-rollout/removed-replica-cannot-move-the-channel`,
  `registry-rollout/publication-rows-are-never-migrated`.
- **Kind.** correctness.

## Already conforming

- Ledger and timestamp positions are backed by their primary keys
  (confirmed: `DB/release_channel_advances.sql:17-36`,
  `DB/schema.sql:2445-2459`). The keys stay; PUB-H1 adds explicit counters.
- Deactivating a channel keeps its floor (confirmed:
  `DB/queries/releases/channels_helpers.rs:21-23`; a channel with no
  frontier skips the floor statements).
- The publication of a releasing stage cannot be failed or aborted
  (confirmed: a `NOT EXISTS` over releasing stages in
  `fail_registry_publication`, and the abort RPC at
  `SVC/service/operations/registries/configuration_mutations.rs:1190-1199`).
  `prune_abandoned_staged_releases` (`DB/retention_prune.rs:1140`,
  formerly `PUB-S1`, confirmed) guards `state = 'draft'` and `updated_at`
  both at selection and at `DELETE` time, so `releasing` stages are never
  pruned even under concurrent transition.
- Persisted monotonic key-roster version floor (formerly `PUB-I2`,
  confirmed): `apply_snapshot_from_placement_with_roster_version`
  (`DB/queries/topology/placements_mutations_apply_snapshot_from_placement.rs:248`)
  is wired into production indexer snapshot paths with `KeysToml::version`
  and revoked-key verification, preventing an older signed roster from
  replacing a newer one (`floor_monotone`, `unverified_refused`).
- Pointer phase requires sealed manifest session (formerly `PUB-J3`,
  confirmed): `advance_registry_publication`
  (`DB/queries/registries/configuration_mutations_registry_publication_class_is_complete.rs:239`)
  serializes `preparing -> writing_pointers` on the registry row and requires
  any associated `registry_publication_manifest_sessions` row to be
  `'sealed'` (`pointer_phase_sealed`,
  `registry/pointer-phase-needs-sealed-manifest`).
- Phase-scoped object presence recording (formerly `PUB-P7`, confirmed):
  `registry_publication_object_presence_statements`
  (`DB/queries/registries/configuration_mutations_record_registry_publication_object_presence.rs:1533-1630`)
  requires `pub.state = 'preparing'` for `immutable` objects while allowing
  `mutable_pointer` presence in `preparing` or `writing_pointers`.
- Bounded, tenant-fair pack admission (`Hub.Publish.PackAdmission`,
  confirmed): `PackAdmission` (`SVC/service/pack_admission.rs`) separates
  two-tier body retention (global cap 4, per-tenant cap 2) from exclusive
  pack validation (cap 1), uses round-robin tenant rotation with a hard queue
  bound of 32 (`MAX_QUEUED_OPERATIONS`), enforces a single overall deadline
  across wait, body collection, validation, placement verification, and
  storage writes (`run_with_deadline`), and returns permits cleanly on
  failure or future cancellation via `futures_channel::oneshot` handoffs.
- The Hub serve route compares the watermark with the head for every
  non-immutable registry path, including `pull_through` mirrors once
  `current_publication_id` exists (formerly `PUB-P3`, confirmed:
  `SVC/service/operations/registries/configuration_mutations.rs:455-468`).
- Fenced publish-lease pointer transitions and atomic expired-lease takeover
  (formerly `PUB-P1`, confirmed): `acquire_publish_lease`
  (`DB/publish_lease.rs:38-135`) atomically fails stale `writing_pointers`
  publications (sparing `releasing` staged releases), clears pending
  watermarks, and drops manifest sessions on takeover;
  `advance_registry_publication_fenced` (`:274`) and
  `commit_ready_registry_publication_fenced` (`:765`) fence pointer-phase
  transitions across RPC, hybrid mirror
  (`NATIVE/mirror/hybrid/publication.rs:161-234`), and seed
  (`NATIVE/seed/publication.rs:240-299`) paths; and startup refuses
  `InMemoryLease` in multi-process, hybrid, and shared-SQL modes
  (`NATIVE/serve_cmd.rs:330`, `:1606`). Pointer restoration on failure is now
  also implemented (`PUB-P2`, below).
- Mutual serialization of registry publications and write-authority changes
  (formerly `PUB-J1`, confirmed): `request_surface_write_promotion`,
  `confirm_surface_write_authority_fenced`, and
  `remove_surface_write_authority` (`DB/queries/runtime/coordination_mutations.rs:206-290`,
  `:1257`, `:1492`) lock the owning `registries` row first and check
  `NOT EXISTS` over in-flight `registry_publications`, mutually fencing
  against publication creation and retry under `READ COMMITTED`.
- Failed write-authority exits (formerly `PUB-A3`, confirmed):
  `cancel_surface_write_promotion` (`coordination_mutations.rs:316-356`)
  allows `failed` rows to exit even when the observed writer became
  ineligible, `request_surface_write_promotion` (`:250-251`) admits new
  promotions from `failed`, and `retry_surface_write_authority` (`:1455`) is
  wired into topology placement mutations and plans (`placements_mutations.rs`,
  `placements_plans.rs`).
- Atomic retirement of superseded `ready` heads across all commit and
  fallback paths (formerly `PUB-P4`, confirmed):
  `set_current_registry_publication` (`:921`) and
  `commit_ready_registry_publication` / `commit_ready_registry_publication_fenced`
  (`:735`, `:765`) atomically retire superseded `ready` heads.
- Abandoned publication recovery and manifest-session cleanup (formerly
  `PUB-P5` and `PUB-M4`, confirmed): `fail_abandoned_registry_publications` /
  `fail_abandoned_registry_publications_at` (`:579`, `:599`), wired into
  `RetentionPruneController` (`SVC/retention_prune.rs:120`), fail abandoned
  `preparing` and `writing_pointers` publications past their deadlines
  (sparing `releasing` stages), clear pending watermarks, and delete
  associated `registry_publication_manifest_sessions` alongside fail, commit,
  retire, takeover, and draft discard/prune transitions.
- Post-commit timestamp admission (formerly `PUB-R1`, confirmed):
  `timestamp_publication_admission` (`DB/release_publication.rs:34-45`,
  `:109-116`) enforces `COMMITTED_PUBLICATION_PREDICATE` (`ready`, or
  `retired` with `completed_at IS NOT NULL`), and both direct
  (`SVC/service/release_publication.rs`) and staged
  (`SVC/service/staged_releases.rs`) paths commit the publication before
  recording timestamps.
- Stage discard/prune publication unbinding and dead `ready` stage cleanup
  (formerly `PUB-J5` and `PUB-S3`, confirmed): `discard_staged_release`
  (`DB/staged_releases.rs:1308-1350`) and `prune_abandoned_staged_releases`
  (`DB/retention_prune.rs:1369`, `:1494`) fail and unbind preparing
  publications and drop their manifest sessions, and dead `'ready'` stage
  state branches have been removed from `DB/staged_releases.rs`.
- Immutable mirror re-admission refusal (formerly `PUB-X5`, confirmed):
  `admit_mirror_import` (`DB/mirror_imports.rs:409-510`) refuses re-admitting
  immutable objects already catalogued as `present` on the target placement
  via both `mirror_immutable_object_is_catalogued` and an atomic SQL
  `NOT EXISTS` guard (`catalogued_has_bytes`).
- Mutual serialization of cache write-ticket admission and write-authority
  changes in `hubRank` lock order (formerly `PUB-A2`, confirmed):
  `push_write_authority_surface_locks`
  (`DB/queries/runtime/coordination_mutations.rs`) locks `cache_gc_state` (or
  `registries`) before `surface_write_authorities` across request, cancel,
  confirm, retry, and remove; `begin_cache_proxy_write_tickets`
  (`DB/cache_upload_tickets_batch.rs:173-255`) locks `cache_gc_state` and
  advances its epoch first; and cache write-ticket admission (including
  replication tickets in `DB/gc_topology/write_tickets.rs`) refuses admission
  when write authority is not ready (`ticket_blocks_promotion`,
  `writer_fixed_in_flight`).
- Cancelled write-authority candidate DB-side fencing (formerly `PUB-A4`,
  confirmed): `cancel_surface_write_promotion`
  (`DB/queries/runtime/coordination_mutations.rs:356-421`) atomically bumps
  the cancelled candidate placement's `surface_placements.resource_version`
  when reverting to a distinct observed placement, while confirmation applies
  the active-writer and epoch fences of `confirm_surface_write_authority_inner`
  (store-side per-placement generation floors remain tracked under
  [PUB-A1](#pub-a1-persisted-write-authority-generation-floors-are-enforced-in-sql-and-pre-write-checks-while-physical-store-side-generation-floors-remain-open)).
- Durable lease fencing for scheduled mirror synchronization (formerly
  `PUB-X1`, confirmed): `renew_publish_lease` (`DB/publish_lease.rs:205`) and
  `verify_publish_lease` (`:238`) are non-reacquiring; `sync_due_mirrors`
  (`SVC/maintenance.rs:86-140`), native local/hybrid mirror executors
  (`NATIVE/mirror.rs`, `NATIVE/mirror/hybrid.rs:695`, `:727`, `:864`,
  `NATIVE/mirror/hybrid/publication.rs:162`, `:218`,
  `NATIVE/mirror/scheduler.rs`), and Worker full-mirror maintenance
  (`WORKER/maintenance.rs:127`, `:153`, `:257`, `:271`) acquire, re-check,
  heartbeat, and release durable `publish_leases` rows
  (`stale_scheduler_refused`, `takeover_fences_scheduler`).
- Previous-head pointer backup and rollback on failed/aborted publications
  (formerly `PUB-P2`, confirmed): `upload_registry_publication_mutable_pointer`
  (`SVC/service/operations/caches/uploads_mutations_upload_cache_object.rs:1192-1221`)
  stashes previous committed pointer bytes under a non-serving backup prefix
  before overwrite; abort/failure recovery
  (`SVC/service/operations/registries/configuration_mutations.rs:1630-1762`)
  deletes new pointers, restores and read-after-write verifies previous head
  pointers (from backup or sibling placement), reinstates presence and
  watermarks via `record_restored_publication_pointer_presence`
  (`DB/queries/registries/configuration_mutations_registry_publication_class_is_complete.rs:1224`)
  and `restore_registry_placement_watermark` (`:1346`), and cleans up backup
  objects on commit or restore (`failed_keeps_serving`, `restore_reinstates`).
- Conditional storage writes and DB fence re-verification for mutable
  pointers (formerly `PUB-P6`, confirmed): `ConditionalWritePrecondition`,
  `ConditionalWriteOutcome`, and `SurfaceWrite::write_conditional`
  (`SVC/surface_write.rs:69`, `:253`) are implemented across `LocalFsWrite`
  and native `S3Write` (`NATIVE/coreports.rs:1355`), Worker `R2Write`
  (`WORKER/surface/r2.rs:62`, `:1620`, `WORKER/r2_adapter.rs:72`, `:156`), and
  Worker `S3Write` (`WORKER/surface/s3.rs:661`), paired with pre- and
  post-write `verify_registry_publication_pointer_fence`
  (`DB/queries/registries/configuration_mutations_registry_publication_class_is_complete.rs:1146`,
  `uploads_mutations_upload_cache_object.rs:1137`, `:1233`, `:1246`, `:1283`);
  provider arrival bounds for unknown-outcome settlement remain tracked under
  [EFF-2](effects.md#eff-2-settlement-needs-an-established-bound-on-late-arrival).
- Server-issued monotonic manifest session epochs (formerly `PUB-M1`,
  confirmed): `begin_registry_publication_manifest_session`
  (`DB/publication_manifest_batch.rs:140-400`) issues monotonic server-backed
  epoch tokens (`ep:<epoch>:<owner_tag>`, parsed via
  `parse_manifest_session_lease_token` at `:32`) backed by
  `registry_publications.mutation_version` so epochs survive session drops
  and reclaim/takeover permanently fences earlier tokens on append (`:450`)
  and seal (`:598`) while preserving idempotent same-caller resume after lost
  begin replies (`begin_fences_earlier_tokens`, `stale_token_refused`,
  `publication-manifest/takeover-fences-old-holder`).
- Head-pinned, build-owner-fenced registry index installs (formerly `PUB-I1`,
  confirmed): `RegistryIndexBuildOwnerFence` and `RegistryIndexInstallFence`
  (`DB/registry_index_build.rs:17-50`), wired through
  `apply_snapshot_from_placement_fenced` and
  `mark_index_empty_from_placement_fenced`
  (`DB/queries/topology/placements_mutations_apply_snapshot_from_placement.rs:223`,
  `:384`, `DB/queries/registries/index_helpers.rs:30`, `:1094`), enforce
  pre-fetch `starting_generation` CAS, active `registry_index_build_heads`
  ownership, and `registry_publication_state.current_publication_id` head
  pinning (with `refs_digest` / `default_commit` verification and
  `registry_index_publication_state` updates) across `SVC/indexer/mod.rs:453`,
  `:478`, `:606`, `:1110`, `WORKER/consoleports.rs:1543`, and
  `NATIVE/image_snapshot.rs:713`, `:732` (`two_builders_one_winner`,
  `source_monotone`, `only_install_changes_index`).
