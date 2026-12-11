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

### PUB-A1 Write authority is confirmed without fencing the old writer

- **Requires.** Confirming a new writer requires a recorded fence of every
  placement at the new generation: each store refuses writes stamped with an
  older generation. This needs a `fenced_generation` column and a store-side
  floor per placement.
- **Code today.** `confirm_surface_write_authority_inner` checks the row
  version, generation, state, candidate eligibility, and the absence of write
  tickets; it has no fence column and no fence predicate
  (`DB/queries/runtime/coordination_mutations.rs:1244-1285`). The optional
  `ControllerLeaseFence` fences the controller, not the old writer.
- **Status.** confirmed.
- **Consequence.** A write admitted under the old generation can still land
  at the old placement after the new writer is confirmed: two writers.
- **Support.** `land_only_at_observed`, `superseded_write_refused`,
  `one_writer_per_generation`; counterexample `unfenced_confirm_two_writers`;
  vectors `write-authority/confirm-without-fence-refused`,
  `write-authority/promotion-fences-old-writer`.
- **Kind.** correctness.

### PUB-A2 No write in flight is an unbacked absence read

- **Requires.** "No write in flight" is a counter on the authority row that
  ticket open, ticket close, and promotion all compare and swap.
  Publications in flight are counted too.
- **Code today.** Request, confirm, and remove use `NOT EXISTS` over
  `cache_write_tickets` (`coordination_mutations.rs:249-253`, `:1280-1283`);
  nothing in that statement covers a registry publication.
- **Status.** confirmed.
- **Consequence.** Under READ COMMITTED a ticket can commit between the read
  and the promotion's commit; for a registry surface nothing blocks promotion
  during a publication.
- **Support.** `ticket_blocks_promotion`, `writer_fixed_in_flight`;
  `writeSkew_reached` for the general shape; vector
  `write-authority/promotion-refused-while-write-in-flight`.
- **Kind.** correctness.

### PUB-A3 A failed authority row can have no exit

- **Requires.** From `failed`, retry, cancel, and a new request all lead to
  `pending` at the next generation, and the writer returns only after fence
  and confirm at that generation.
- **Code today.** `retry_surface_write_authority`
  (`coordination_mutations.rs:1395`) has no caller in `crates/hub`;
  `cancel_surface_write_promotion` (`:288`, called from
  `SVC/service/operations/topology/placements_mutations.rs:766`) requires the
  observed writer to still be eligible; request requires a reconciled row
  (`:228`).
- **Status.** confirmed.
- **Consequence.** A failed row whose observed writer is no longer eligible
  has no exit.
- **Support.** `can_become_ready`, `can_remove`; vectors
  `write-authority/failed-retry-exits`,
  `write-authority/failed-cancel-restores-after-fence`.
- **Kind.** lifetime.

### PUB-A4 A cancelled candidate is not fenced before the old writer returns

- **Requires.** Recording the fence requires every placement's floor at the
  new generation, including the cancelled candidate's, before the old writer
  is confirmed again.
- **Code today.** Cancel re-requests the observed writer under a new
  generation, and confirm then has no fence requirement (PUB-A1).
- **Status.** confirmed.
- **Consequence.** A write on its way to the cancelled candidate can land
  after the old writer is back.
- **Support.** `land_only_at_observed`, `fenced_pending_lands_nothing`; vector
  `write-authority/failed-cancel-restores-after-fence`.
- **Kind.** correctness.

## Manifest session

### PUB-M1 Manifest session fence is caller-derived rather than a server-issued monotonic epoch

- **Requires.** The manifest session's fence is a server-issued epoch:
  `begin` returns the next value of a counter that lives on the publication
  row and survives a drop, and append and seal compare it in the row update.
  A begin that creates or takes over a session fences every earlier token.
- **Code today.** `begin_registry_publication_manifest_session`
  (`DB/publication_manifest_batch.rs:78`) is now atomic, masks sealed lease
  tokens, rejects mismatched live tokens, and derives deterministic
  caller-scoped lease tokens (`SVC/service/publication_manifest.rs`) so
  retries after a lost `begin` reply resume cleanly without locking out the
  caller for 15 minutes. The remaining gap is that the fence is still a
  caller-derived token rather than a server-issued monotonic epoch counter on
  the publication row that survives a session drop.
- **Status.** confirmed.
- **Consequence.** Unauthorized takeover of a live session token and retry
  lockout are closed, but the fence still relies on token derivation rather
  than a monotonic epoch counter surviving drops.
- **Support.** `begin_fences_earlier_tokens`, `stale_token_refused`,
  `session_simulates`, `superseded_holder_refused`; vector
  `publication-manifest/takeover-fences-old-holder`.
- **Kind.** correctness.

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

### PUB-M4 A session is never removed with its publication

- **Requires.** A session is dropped with its publication, so a session that
  admitted a wrong chunk and can never seal does not outlive the
  publication's deadline.
- **Code today.** No `DELETE FROM registry_publication_manifest_sessions`
  exists in `DB/publication_manifest_batch.rs` or
  `configuration_mutations_registry_publication_class_is_complete.rs`; failed
  sessions stay indefinitely.
- **Status.** confirmed.
- **Consequence.** A session that can never seal stays in the table.
- **Support.** `can_end`, `drop_refuses_every_token`; vector
  `publication-manifest/dropped-session-keeps-epochs`.
- **Kind.** lifetime.

## Publication

### PUB-P1 The publish lease fences no publication transition

- **Requires.** The pointer phase is a slot plus an epoch on the registry's
  publication state row, checked in every pointer-phase transaction and never
  handed over by time alone: recovery fails the holder and advances the
  epoch, and the slot stays with the failed publication until its pointers
  are restored. The epoch advances only when the slot's holder is failed.
  This needs `pointer_publication_id`, `pointer_epoch`, and
  `pointer_expires_at`.
- **Code today.** `acquire_publish_lease` (`DB/publish_lease.rs:28-109`) is
  now atomic and wired for both PostgreSQL and MySQL (`NATIVE/serve_cmd.rs`).
  However, `publish_leases` remains admission-only (no publication
  transition checks it), time-based takeover does not fail the prior holder,
  the SQLite/default configuration uses `InMemoryLease`
  (`NATIVE/server.rs:152`), and the mirror and seed drivers still enter
  `writing_pointers` without taking a publish lease
  (`NATIVE/mirror/hybrid/publication.rs:150-182`,
  `NATIVE/seed/publication.rs:235-278`).
- **Status.** confirmed.
- **Consequence.** A holder that stalls past its lease and resumes writes
  pointers alongside its successor; a mirror or seed publication can write
  pointers beside a client's.
- **Support.** `one_pointer_phase`, `slot_blocks_others`,
  `stale_token_refused`, `expired_holder_refused`, `slot_simulates`,
  `slot_stricter_than_lease`, `sibling_failure_keeps_holder`; counterexamples
  `lapsing_slot_two_pointer_phases`, `sibling_abort_revokes_holder`, and
  `admission_only_double_write` for the general pattern; vectors
  `publication/lapsed-slot-is-not-handed-over`,
  `publication/sibling-abort-keeps-holder-token`.
- **Kind.** correctness.

### PUB-P2 A failed publication leaves its pointers installed

- **Requires.** The watermark records the publication it replaced in the
  statement that sets it pending. Failing a publication moves every watermark
  naming it back to pending restore, and the pointers are restored per
  placement before the slot is released.
- **Code today.** `fail_registry_publication`
  (`DB/queries/registries/configuration_mutations_registry_publication_class_is_complete.rs:302-338`)
  now clears `registry_placement_publication_watermarks.pending_publication_id`
  and advances `resource_version` (`:327-335`), leaving
  `mutable_publication_id` fail-closed as `NULL` so subsequent publications
  are no longer deadlocked. The remaining gap is that pointer advance still
  does not record the replaced publication on the watermark, and failing a
  publication does not restore the previous pointers on affected placements.
- **Status.** confirmed.
- **Consequence.** Clearing `pending_publication_id` unblocks later
  publications and keeps Hub reads fail-closed on affected placements, but
  partially written pointers from the failed publication remain in the store
  until a subsequent publication overwrites them.
- **Support.** `failed_keeps_serving`, `begin_records_previous`,
  `restore_reinstates`, `failure_leaves_no_trace`, `can_retire`;
  counterexample `abort_without_restore_strands_placement`; vector
  `publication/abort-restores-previous-pointers`.
- **Kind.** correctness and lifetime.

### PUB-P3 A pull-through mirror registry is served without the watermark comparison

- **Requires.** Hub readers are served mutable paths only from a placement
  whose watermark names the current head. During a pointer phase the
  placements being advanced serve no mutable path.
- **Code today.** The Hub serve route conforms: `readable_surface_placements`
  under `RegistryCurrentPublication` requires
  `p.mutable_publication_id = current_publication_id`
  (`DB/queries/topology/placements_reads.rs:64-87`), selected for every
  non-immutable registry path (`SVC/placement_read.rs:530-541`). The
  exception is a `pull_through` mirror registry, which is served `Untracked`
  with no watermark comparison
  (`SVC/service/operations/registries/configuration_mutations.rs:338-343`).
  Readers that go to the store through a CDN were not traced.
- **Status.** confirmed for the Hub serve route and the pull-through
  exception; reported for readers behind a CDN.
- **Consequence.** A pull-through registry's mutable paths can be read from a
  placement that is mid-advance or behind the head.
- **Support.** `served_pointers_are_head`, `pending_not_served`,
  `nothing_partial_discoverable`.
- **Kind.** correctness.

### PUB-P4 Fallback current-head setters do not retire prior heads and commit releases no pointer slot

- **Requires.** Moving a publication to `ready`, updating
  `registry_publication_state.current_publication_id`, retiring the previous
  head row, and releasing the pointer slot occur in one atomic transaction on
  every publisher path, so no `ready` non-head publication exists and a
  replayed commit is a no-op.
- **Code today.** Service, hybrid mirror, and seed commit paths all now use
  `commit_ready_registry_publication`
  (`DB/queries/registries/configuration_mutations_registry_publication_class_is_complete.rs:427`),
  which atomically moves `writing_pointers -> ready`, flips
  `current_publication_id`, and retires the superseded head to `'retired'`
  (and release-chain operations in `DB/release_publication.rs` accept
  committed `'retired'` heads). The remaining gap is that fallback
  `set_current_registry_publication` paths do not retire prior heads and
  commit does not yet release a durable pointer slot column (`PUB-P1`).
- **Status.** confirmed.
- **Consequence.** Primary client, mirror, and seed commits are atomic and
  retire superseded heads cleanly, while fallback paths and pointer-slot
  release remain to be aligned with `PUB-P1`.
- **Support.** `no_ready_non_head`, `commit_installs_everywhere`,
  `commit_replay_is_noop`, `head_can_be_replaced`; counterexample
  `ready_without_flip_is_overtaken`; vector
  `publication/ready-and-head-are-one-step`.
- **Kind.** correctness.

### PUB-P5 No deadline or background recovery for a publication

- **Requires.** Every publication has a deadline (24 hours while preparing,
  a choice of the specification; 300 seconds in the pointer phase) and a
  recovery path that needs no publisher: expiry, then the restore steps, all
  row compare-and-swap steps for a job worker.
- **Code today.** The only writers of `registry_publications.state` are
  `advance_registry_publication`, `fail_registry_publication`, and
  `retry_failed_registry_publication`, all called from request handlers, the
  seed, and the mirror driver. No periodic task transitions a publication and
  the table has no deadline column (`DB/schema.sql:1102-1130`). A stuck
  publication blocks index mutations
  (`DB/queries/registries/index_helpers.rs:929-931`) and registry delete
  (`DB/registry_delete.rs:234-236`).
- **Status.** confirmed.
- **Consequence.** A publication abandoned in `preparing` or
  `writing_pointers` stays forever, and with it the index and the deletion of
  its registry.
- **Support.** `can_retire`, `recovery_simulates_job`,
  `recovery_job_can_succeed`, `head_can_be_replaced`; counterexample
  `no_reaper_stuck`; vectors `publication/abandoned-preparing-expires`,
  `publication/crash-in-pointer-phase-recovered-by-deadline`.
- **Kind.** lifetime.

### PUB-P6 Pointer keys are overwritten with no ordering between publications

- **Requires.** One pointer write per placement at a time; the next is sent
  only after the last was settled as landed or lost, and recovery waits for
  that settlement.
- **Code today.** For the direct writers, `write(path, bytes)` has no
  precondition (`SVC/surface_write.rs:207`); Worker R2 is
  `bucket.put(key, bytes)` (`WORKER/surface.rs:1543-1562`), and native S3
  passes `if_match = None` (`NATIVE/coreports.rs:2367-2385`). The guards are
  SQL-side before and after the write. On the hybrid Worker path the per-key
  Durable Object guard serializes writes per key but carries no publication
  id or epoch.
- **Status.** confirmed for the direct writers.
- **Consequence.** A pointer write dispatched before a publication is failed
  still lands, possibly after the restore, and nothing orders it against a
  newer publication's write.
- **Support.** `served_pointers_are_head`, `pointer_simulates_guard`,
  `unsettled_write_blocks_next`, `fate_before_settlement`; vectors
  `publication/crash-in-pointer-phase-recovered-by-deadline`,
  `publication/lost-pointer-write-is-resent`.
- **Kind.** correctness.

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

### PUB-I1 Index install checks starting generation, but not build owner or current publication head

- **Requires.** Installing an index is a compare-and-swap on the generation
  the builder read and requires the candidate to derive from the current
  head.
- **Code today.** Snapshot install and empty-index marking now enforce
  compare-and-swap on the pre-fetch `starting_generation`
  (`DB/queries/topology/placements_mutations_apply_snapshot_from_placement.rs:248-399`,
  `mark_index_empty_from_placement_at_generation` at `:299`, across indexer
  and worker callers). The remaining gap is that `registry_index_build_heads`
  is still not checked on install, the candidate is not pinned to
  `current_publication_id`, and `NATIVE/image_snapshot.rs` still passes
  `expected_generation = None`.
- **Status.** confirmed.
- **Consequence.** Slow indexer and empty-index builders can no longer
  silently overwrite a newer generation, but `image_snapshot.rs` and
  publication-head / build-owner checks remain open.
- **Support.** `two_builders_one_winner`, `source_monotone`,
  `only_install_changes_index`; counterexample
  `unfenced_install_goes_backward`; vectors
  `index/slow-builder-cannot-overwrite-newer-index`,
  `index/two-builders-one-winner`.
- **Kind.** correctness.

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

### PUB-R1 A timestamp version is recorded before commit

- **Requires.** A timestamp version is recorded in the commit transaction or
  after it.
- **Code today.** `timestamp_publication_admission` admits publications in
  `preparing`, `writing_pointers`, or `ready` (`release_publication.rs:47`),
  although its rustdoc says the publication must be ready. The service
  records the row before committing, in a separate transaction
  (`SVC/service/release_publication.rs:412-432`); the staged path batches it
  with the freeze (`SVC/service/staged_releases.rs:1093-1108`).
- **Status.** confirmed.
- **Consequence.** A publication that then fails leaves its timestamp version
  consumed.
- **Support.** `timestamp_committed`; counterexample
  `early_timestamp_burns_version`; vector
  `release-chain/timestamp-waits-for-commit`.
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

## Staged releases

### PUB-S3 A ready stage state is accepted and never written

- **Requires.** Staged releases have no `ready` state.
- **Code today.** Guards accept `ready` and no code writes it
  (`DB/staged_releases.rs:861`, `:946`, `:1103`, `:1177`).
- **Status.** confirmed.
- **Consequence.** None known; the state is dead.
- **Support.** `releasing_only_forward`, `can_be_removed`.
- **Kind.** design change.

## Mirror imports

### PUB-X1 Mirror scheduling takes no lease

- **Requires.** Mirror scheduling runs under a fenced lease
  (`mirror_scheduler_leases` with an epoch and an expiry); every import
  transition carries its epoch, and no token acts before the first acquire.
- **Code today.** There is no lease in `NATIVE/mirror/scheduler.rs`; it runs
  from the unguarded `periodic-housekeeping` task on every replica
  (`NATIVE/main.rs:1794-1806`). What limits the damage is one row per source
  path (a unique index) and transitions that compare the exact prior progress
  JSON and pinned resource versions (`DB/mirror_imports.rs:568-582`), not a
  scheduler epoch.
- **Status.** confirmed.
- **Consequence.** Two replicas drive one import at once; each transition is
  decided by whichever compare happens to match.
- **Support.** `stale_scheduler_refused`, `takeover_fences_scheduler`,
  `no_token_before_acquire`, `scheduler_simulates`, `initial_admit_refused`;
  counterexample `unacquired_scheduler_admits`; vectors
  `mirror-import/takeover-fences-old-scheduler`,
  `mirror-import/no-token-before-first-acquire`.
- **Kind.** correctness.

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

### PUB-X3 Mirror unknown-outcome settlement depends on arrival bounds and attempt stamps

- **Requires.** A mirror store effect whose reply was lost settles by a
  read-back under the per-key guard.
- **Code today.** `settle_unknown_by_readback_at` and DO alarm recovery are
  now wired into `HybridObjectGuard` and `external.rs`
  ([EFF-1](effects.md#eff-1-automatic-unknown-settlement-is-wired-but-lacks-a-qualified-arrival-bound-and-attempt-stamp),
  [EFF-4](effects.md#eff-4-dispatch-marks-are-wired-in-hybridobjectguard-and-externalrs-with-deterministic-operation-ids)).
  The remaining gap is the same provider arrival-bound and attempt-stamp
  dependency as `EFF-2` and `EFF-3`.
- **Status.** confirmed.
- **Consequence.** Mirror unknown outcomes now have an automated readback
  and undispatched settlement path, while full soundness against unbounded
  late arrivals awaits `EFF-2` and `EFF-3`.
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

### PUB-X5 A catalogued object must not be admitted for import again

- **Requires.** An object already in the catalogue is not admitted for
  import again, and a published row's bytes are at the final key.
- **Code today.** Not examined.
- **Status.** reported.
- **Consequence.** A re-admitted, then aborted, import would delete the bytes
  of a catalogued object.
- **Support.** `catalogued_has_bytes`; vector
  `mirror-import/catalogued-object-not-readmitted`.
- **Kind.** correctness.

## The registry as one machine

### PUB-J1 A publication is not a write in flight at the authority

- **Requires.** A publication is created only where the authority has an
  effective writer that is one of its required placements, and it holds a
  ticket on the authority row from create until it commits or its failure is
  retired. While a ticket is open no change of writer is accepted.
- **Code today.** Request, confirm, and remove check only cache tickets
  (PUB-A2). Whether creating a publication checks the effective writer was
  not examined.
- **Status.** confirmed for the promotion statements; reported for create.
- **Consequence.** The writer of a registry can change under a publication
  that is uploading or writing pointers to the old writer.
- **Support.** `one_effective_writer`, `writer_fixed_in_flight`,
  `writes_land_at_writer`; vectors
  `registry/create-needs-an-effective-required-writer`,
  `registry/writer-change-refused-while-publication-in-flight`,
  `registry/publication-ticket-is-not-closable-by-others`.
- **Kind.** correctness.

### PUB-J2 Index blocking is narrowed to writing_pointers, without a dedicated slot-busy flag column

- **Requires.** The index row's busy flag is the pointer slot: set in the
  transaction that takes the slot and cleared in the one that frees it. An
  index may be installed while publications are only preparing.
- **Code today.** `registry_index_mutation_guard` now blocks only
  `writing_pointers` publications (not `preparing`), and
  `advance_registry_publication`
  (`DB/queries/registries/configuration_mutations_registry_publication_class_is_complete.rs:239`)
  locks the registry row and batches begin/finalize pointer advances
  atomically. The remaining gap is that there is no dedicated pointer-slot
  busy column shared between the publication state and index state rows
  (`PUB-P1`).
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
- **Code today.** `advance_registry_publication`
  (`DB/queries/registries/configuration_mutations_registry_publication_class_is_complete.rs:239`)
  now blocks unstaged sibling publications from entering `writing_pointers`
  while a pre-commit `'releasing'` staged release is active, preventing a
  sibling from overtaking the frozen stage. The remaining gap is that
  `begin_staged_release_finalization` (`DB/staged_releases.rs`) still leaves
  the stage's own publication in `'preparing'` rather than taking the
  pointer slot in the freeze batch itself.
- **Status.** confirmed.
- **Consequence.** Unstaged siblings can no longer commit past a frozen
  releasing stage, though unifying the freeze and pointer-slot acquisition
  into one transaction awaits `PUB-P1`.
- **Support.** `frozen_holds_slot`, `frozen_stage_can_release`,
  `frozen_publication_cannot_fail`, `stale_parent_cannot_open`;
  counterexample `frozen_before_slot_strands_stage`; vectors
  `registry/stage-freeze-takes-the-pointer-slot`,
  `registry/stale-sibling-cannot-overtake-frozen-stage`,
  `registry/stage-publication-opens-only-through-freeze`.
- **Kind.** lifetime.

### PUB-J5 Discarding or pruning a stage unbinds its publication

- **Requires.** A stage's binding ends with the draft: a discarded or pruned
  stage's publication is an ordinary publication again and is failed at its
  deadline.
- **Code today.** Not examined; the code has no publication deadline
  (PUB-P5).
- **Status.** reported.
- **Consequence.** The publication of a discarded stage would stay unfinished.
- **Support.** `can_retire`; vector
  `registry/discarded-stage-unbinds-its-publication`.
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
  now locks the owning surface row before evaluating
  `SOLE_LIVE_COPY_DRAIN_GUARD`, removes the `desired_state = 'offline'`
  bypass, and protects objects of pinned `'retired'` publications. The
  remaining gap is that placements still have no `attached` / `draining` /
  `removed` lifecycle state machine, no drain controller, and no placement-ID
  non-reuse guard.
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

### PUB-D1 Publication steps are not fenced by incarnation after a restore

- **Requires.** Every publication transaction names the caller's
  incarnation and every publication row carries the incarnation that created
  it. A restore mints a new incarnation and enters reconciliation, which
  fails every `preparing` and `writing_pointers` row, frees the slot, sets
  each watermark to the head exactly where the store holds the head's
  pointers and to nothing elsewhere, and raises the generation counter above
  every generation a store names. Flooring the epoch is not enough: the
  restored epoch reissues numbers issued after the capture.
- **Code today.** Not searched.
- **Status.** reported.
- **Consequence.** A restored publication that was writing pointers commits
  over a head published after the backup; a token from before the restore is
  accepted on a different publication; a new publication is verified against
  the pointers of a lost one.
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

### PUB-D2 A registry is not reconciled as a whole after a restore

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
- **Code today.** Not searched.
- **Status.** reported.
- **Consequence.** With the restored rows trusted, a channel lists a release
  older than the floor consumers were given, a published index generation is
  issued again with other content, and writes land at two placements under
  one generation.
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
  non-immutable registry path (confirmed; the exception is PUB-P3).
