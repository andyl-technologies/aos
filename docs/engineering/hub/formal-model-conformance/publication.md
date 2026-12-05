# Conformance: publication

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

### PUB-A1 Write authority is confirmed without fencing the old writer

- **Requires.** Confirming a new writer requires a recorded fence of every
  placement at the new generation: each store refuses writes stamped with an
  older generation. This needs a `fenced_generation` column and a store-side
  floor per placement.
- **Code today.** `confirm_surface_write_authority_inner` checks the row
  version, generation, state, candidate eligibility, and the absence of write
  tickets; it has no fence predicate
  (`crates/hub/aos-hub-db/src/db/queries/runtime/coordination_mutations.rs:1244-1285`).
- **Status.** confirmed.
- **Consequence.** A write admitted under the old generation can still land
  at the old placement after the new writer is confirmed: two writers.
- **Support.** `land_only_at_observed`, `superseded_write_refused`;
  counterexample `unfenced_confirm_two_writers`.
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
- **Support.** `ticket_blocks_promotion`; `writeSkew_reached` for the general
  shape.
- **Kind.** correctness.

### PUB-A3 A failed authority row can have no exit

- **Requires.** From `failed`, retry, cancel, and a new request all lead to
  `pending` at the next generation.
- **Code today.** `retry_surface_write_authority`
  (`coordination_mutations.rs:1395`) has no caller in `crates/hub`; cancel
  requires the observed writer to still be eligible; request requires a
  reconciled row (`:228`).
- **Status.** confirmed.
- **Consequence.** A failed row whose observed writer is no longer eligible
  has no exit.
- **Support.** `can_become_ready`, `can_remove`.
- **Kind.** lifetime.

### PUB-P1 The publish lease fences no publication transition

- **Requires.** The pointer phase is a slot plus an epoch on the registry's
  publication state row, checked in every pointer-phase transaction and never
  handed over by time alone: recovery fails the holder and advances the
  epoch.
- **Code today.** `DatabasePublishLease` is selected only for PostgreSQL
  (`crates/hub/aos-hub-native/src/main.rs:1560`); `publish_leases` is
  referenced only by `publish_lease.rs` and the registry delete paths, so no
  publication transition checks the holder.
- **Status.** confirmed.
- **Consequence.** A holder that stalls past its lease and resumes writes
  pointers alongside its successor; each holds a watermark the other needs.
- **Support.** `one_pointer_phase`, `slot_blocks_others`,
  `expired_holder_refused`; counterexample `lapsing_slot_two_pointer_phases`.
- **Kind.** correctness.

### PUB-P2 A failed publication leaves its pointers installed

- **Requires.** The watermark records the publication it replaced in the
  statement that sets it pending. Failing a publication moves every watermark
  naming it back to pending restore, and the pointers are restored per
  placement before the slot is released.
- **Code today.** The only writers of the watermark are the pointer advance
  begin and finalize functions
  (`crates/hub/aos-hub-db/src/db/queries/registries/configuration_mutations_record_registry_publication_object_presence.rs:420`,
  `:514`); `fail_registry_publication` has no watermark statement
  (`crates/hub/aos-hub-db/src/db/queries/registries/configuration_mutations_registry_publication_class_is_complete.rs:302-311`).
- **Status.** confirmed (by search of those functions).
- **Consequence.** A failed publication's pointers stay in the store, its
  watermark stays pending, and the next publication is blocked.
- **Support.** `failed_keeps_serving`, `restore_reinstates`,
  `failure_leaves_no_trace`; counterexample
  `abort_without_restore_strands_placement`.
- **Kind.** correctness and lifetime.

### PUB-P4 Ready and the head flip are two statements

- **Requires.** One commit transaction marks the publication ready, makes it
  the head, and retires the previous head. A replayed commit on the head is
  an accepted no-op.
- **Code today.** `commit_registry_publication` advances to `ready` and then
  calls `set_current_registry_publication` separately
  (`crates/hub/aos-hub-service/src/service/operations/registries/configuration_mutations.rs`,
  around `:1071` and `:1097`); its already-ready branch (`:872-925`) returns
  without flipping the head.
- **Status.** confirmed.
- **Consequence.** A crash between the two leaves a ready publication that is
  not the head and that a retry never makes the head; a sibling can overtake
  it.
- **Support.** `no_ready_non_head`, `commit_replay_is_noop`; counterexample
  `ready_without_flip_is_overtaken`.
- **Kind.** correctness.

### PUB-I1 Index install does not check the build owner

- **Requires.** Installing an index is a compare-and-swap on the generation
  the builder read and requires the candidate to derive from the current
  head.
- **Code today.** `registry_index_build_heads` is referenced only in
  `crates/hub/aos-hub-db/src/db/registry_index_build.rs`, so the snapshot
  apply does not check the build owner. That native indexing has no
  cross-replica exclusion is reported.
- **Status.** confirmed for the reference search.
- **Consequence.** A slow builder replaces a newer index with an older one.
- **Support.** `two_builders_one_winner`, `source_monotone`; counterexample
  `unfenced_install_goes_backward`.
- **Kind.** correctness.

### PUB-C1 The release ledger advances channels without the floor

- **Requires.** Both channel producers go through one `advance`: a
  compare-and-swap on the channel row that requires the target at or above
  the floor and attested by the verified index, and sets the floor to the
  target. The floor moves onto the channel row.
- **Code today.** `advance_release_channel` in
  `crates/hub/aos-hub-db/src/db/release_publication.rs` never mentions
  `channel_floors`, and `Coordinator::advance_floor` has no production
  caller. The indexer's use of floor guard statements is reported.
- **Status.** confirmed.
- **Consequence.** A ledger advance can set a channel's frontier below its
  rollback floor.
- **Support.** `frontier_never_regresses`, `advance_one_winner`;
  counterexample `unsynchronized_ledger_goes_below_floor`.
- **Kind.** correctness.

### PUB-R1 A timestamp version is recorded before commit

- **Requires.** A timestamp version is recorded in the commit transaction or
  after it.
- **Code today.** `timestamp_publication_admission` admits publications in
  `preparing`, `writing_pointers`, or `ready`
  (`crates/hub/aos-hub-db/src/db/release_publication.rs:47`). That the
  service records the row before committing is reported.
- **Status.** confirmed for the admission predicate.
- **Consequence.** A publication that then fails leaves its timestamp version
  consumed.
- **Support.** `timestamp_committed`; counterexample
  `early_timestamp_burns_version`.
- **Kind.** correctness.

### PUB-S1 Pruning deletes releasing stages

- **Requires.** Pruning never deletes a staged release in `releasing`;
  recovery drives its finalization instead.
- **Code today.** `prune_abandoned_staged_releases` deletes rows in `draft`
  or `releasing` past the cutoff
  (`crates/hub/aos-hub-db/src/db/retention_prune.rs:1067`).
- **Status.** confirmed.
- **Consequence.** The record of a release that is already public is deleted.
- **Support.** `releasing_never_pruned`, `releasing_can_release`;
  counterexample `pruned_releasing_loses_release`.
- **Kind.** correctness.

### PUB-X2 A mirror import cannot be aborted

- **Requires.** Any uncommitted import row can be aborted without the pin
  check; its store objects are removed before the row.
- **Code today.** The only `DELETE FROM mirror_import_objects` is at
  `crates/hub/aos-hub-db/src/db/mirror_imports.rs:624`. That it requires the
  `committed` state is reported.
- **Status.** reported for the state requirement.
- **Consequence.** A row whose pins went stale stays admitted forever and
  blocks registry deletion.
- **Support.** `can_clear_row`, `can_delete_registry`; counterexample
  `no_abort_stuck`.
- **Kind.** lifetime.

### PUB-X3 Mirror unknown outcomes have no settlement

- **Requires.** A mirror store effect whose reply was lost settles by a
  read-back under the per-key guard.
- **Code today.** A crash between the pending mutation and its receipt is
  reported to refuse everything with no settlement path.
- **Status.** reported.
- **Consequence.** As [EFF-1](effects.md#eff-1-an-unknown-outcome-fences-its-key-with-no-settlement).
- **Support.** `unknown_blocks_everything`, `can_clear_row`.
- **Kind.** lifetime.

Smaller items:

| Item | Requires | Code today | Status | Kind |
| --- | --- | --- | --- | --- |
| PUB-A4 | A cancelled candidate is fenced before the old writer returns. Follows from PUB-A1. | Cancel re-requests the observed writer under a new generation. | confirmed | correctness |
| PUB-M1 | The manifest session's fence is a server-issued epoch checked in the session compare-and-swap (`begin_fences_earlier_tokens`). | The lease token is reported to be a client-supplied UUID. | reported | correctness |
| PUB-M2 | Append and seal do not consult the clock. | Reported to require an unexpired lease. | reported | design change |
| PUB-M3 | The same manifest under a new generation is allowed. | A unique key on (registry, manifest digest) is reported to reject it. | reported | lifetime |
| PUB-M4 | A session is removed with its publication (`can_end`). | Not examined. | reported | lifetime |
| PUB-P3 | Hub readers are served mutable paths only from a placement whose watermark names the current head (`served_pointers_are_head`). During a pointer phase the placements being advanced serve no mutable path. | Whether every read route compares the watermark with the head was not confirmed. | reported | correctness |
| PUB-P5 | Every publication has a deadline (24 hours while preparing, a proposal; 300 seconds in the pointer phase) and a recovery path that needs no publisher (`can_retire`, `no_reaper_stuck`). | No background transition out of `preparing` or `writing_pointers` is reported. | reported | lifetime |
| PUB-P6 | One pointer write per placement at a time; recovery waits for settlement. | Pointer keys are reported to be overwritten unconditionally. | reported | correctness |
| PUB-P7 | Immutable presence is recorded, and objects declared, only while preparing. | Presence is reported to be recorded in the pointer phase too. | reported | design change |
| PUB-P8 | A failed publication is not resumed in place; a retry is a new publication against the current head. This removes a feature. | `retry_failed_registry_publication` is reported to move `failed` back to `preparing`. | reported | design change |
| PUB-I2 | The index row carries a roster floor; an install with an older roster is refused (`floor_monotone`). | No persisted roster floor was found. | reported | correctness |
| PUB-I3 | Artifact snapshots may be built across transactions, with exits for `building` and `failed`. | Build and completion are reported to share one batch. | reported | design change |
| PUB-C2 | A ledger channel advance is attested by signed registry content. | The ledger path is reported to require chain evidence, not the indexed signed tag. | reported | correctness |
| PUB-S3 | Staged releases have no `ready` state. | Reported accepted by guards and never written. | reported | design change |
| PUB-X1 | Mirror scheduling runs under a fenced lease; every import transition carries its epoch (`takeover_fences_scheduler`). | No lease in `crates/hub/aos-hub-native/src/mirror/scheduler.rs`. | confirmed | correctness |
| PUB-X4 | Retiring an import deletes its stage object in the same step (`nothing_left_behind`). | Stage cleanup is reported to be fire-and-forget after the row is deleted. | reported | lifetime |
| PUB-X5 | An object already in the catalogue is not admitted for import again. Found while proving the invariant: a re-admitted, then aborted, import would delete a catalogued object's bytes. | Not examined. | reported | correctness |

Already conforming: ledger and timestamp positions are backed by their
primary keys, deactivating a channel keeps its floor, and the publication of
a releasing stage cannot be failed (all reported).
