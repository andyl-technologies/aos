# Conformance: binary cache

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

What the model does not yet prove for this area is listed under
[Limits](../formal-model.md#limits). `GT` is
`crates/hub/aos-hub-db/src/db/gc_topology/` (split from the former
`gc_topology.rs`), `RP` is `crates/hub/aos-hub-db/src/db/retention_prune.rs`,
`SCHEMA` is `crates/hub/aos-hub-db/src/db/schema.sql`, and `UH` is
`crates/hub/aos-hub-service/src/service/operations/caches/uploads_helpers.rs`.
The design pages were not consulted for this area.

The entries are grouped as the model is: the [pipeline](#pipeline) from
upload to physical deletion, [replication](#replication) between
placements, and [multipart uploads](#multipart-uploads).

## Pipeline

### CACHE-25 Orphan archives are never recorded or reclaimed

- **Requires.** A publication records every observed archive that no
  catalogued narinfo names, with a first-seen time kept across publications.
  A plan may list orphans older than the orphan grace (7 days in
  `Hub.Cache.Timing.standard`, a choice of the specification). An apply
  creates their jobs through the same path as any archive's, so there is no
  job under a ticket and none while an active sharer exists.
- **Code today.** Reported to have no orphan sweep.
- **Status.** reported.
- **Consequence.** An archive whose narinfo never follows, or whose last
  sharer was reaped while the archive's own deletion was given up, stays
  stored and charged, and marking can never find it.
- **Support.** `mem_publishOrphans`, `publishOrphans_kept`,
  `publishOrphans_found`, `ticketed_orphan_kept`, `apply_jobs_condemned`,
  `apply_jobs_observed`, `orphans_can_be_reclaimed`; vectors
  `cache-inventory/orphan-archive-recorded-until-adopted` and
  `cache-deletion/orphan-archives-collected-after-grace`.
- **Kind.** lifetime.

### CACHE-27 Apply scopes ticket guards to plan keys, but remains all-or-nothing on overlapping tickets

- **Requires.** An apply drops each candidate that a holding ticket guards,
  on its narinfo or its archive, and everything such a candidate refers to,
  and records them as skipped. It creates no job for a held key. The apply
  is never refused for a ticket.
- **Code today.** The whole-cache ticket gate is removed from mark begin
  (`GT/plans.rs:1277-1305`) and `apply_cache_gc_plan_topology`
  (`GT/plans.rs:1737`) now checks only write tickets overlapping the plan's
  candidates, referrers, dependencies, or actions (`CACHE-23`, now
  conforming). The remaining gap is that an overlapping ticket still refuses
  the whole apply instead of skipping only the held candidate and its
  references.
- **Status.** confirmed.
- **Consequence.** Unrelated uploads elsewhere in the cache no longer block
  collection, while a ticket overlapping one candidate in the plan still
  requires replanning rather than partial-plan skipping.
- **Support.** `apply_spares_ticketed`, `apply_leaves_no_dangling`,
  `apply_never_waits_for_tickets`, `apply_takes_whole_plan`,
  `apply_spares_held_keys`; vector
  `cache-gc/apply-skips-ticketed-candidate-and-its-references`.
- **Kind.** design change.

Smaller items:

| Item | Requires | Code today | Status | Kind |
| --- | --- | --- | --- | --- |
| CACHE-3 | A ticket is covered by an inventory attempt that began after it completed, compared by attempt counter (`Stamped.reach`). | Compared by wall clock, `finished_at <= created_at` (`GT/inventory.rs`): two clocks. | confirmed | correctness |
| CACHE-5 | A delete is conditional on the upload version (`etag_only_deletes_fresh_upload`, `exact_identity_spares_fresh_upload`). | External and R2 deletes are reported to require a provider version and a strong ETag (`crates/hub/aos-hub-native/src/storage_work/external_delete.rs`); other backends fall back to ETag, hash, and size (`crates/hub/aos-hub-service/src/surface_write.rs:50-59`). See [EFF-5](effects.md#eff-5-guarded-r2-and-s3-deletes-now-enforce-version-checks-while-incarnation-based-guards-and-other-backends-remain-open). | reported | correctness |
| CACHE-6 | Mark completion compares the epoch its roots were read at; a mark with coverage errors may complete but stamps nothing and supports no plan or apply (`live_root_query_collects_rooted`, `tombstoned_root_blocks_apply`). | `complete_cache_gc_generation` (`GT/plans.rs`) queries live `staged_store_closure` instead of frozen begin-time roots and refuses completion outright on coverage errors. | confirmed | correctness |
| CACHE-15 | Publication computes the catalog from staged observations plus covered tickets; the scanner supplies no object list (`discovered_catalogued`). | `publish_cache_inventory_topology` (`GT/inventory.rs:1139`) allows concurrent active tickets to carry over (`CACHE-19`, now conforming), while still publishing from scanner-staged candidates rather than pure observations + covered tickets. | confirmed | correctness |
| CACHE-16 | A root on a tombstoned object is accepted, revives nothing, and makes every later mark unclean until the path is republished or the root removed (`tombstoned_root_blocks_apply`). This stalls collection for the whole cache. | Missing or tombstoned roots fail `complete_cache_gc_generation` outright instead of completing an unclean mark (`GT/plans.rs`). | confirmed | design change |
| CACHE-28 | A plan lists its candidates referrers first and is refused otherwise; closure from above is checked at plan time only, and the apply computes its own closed set (`referrersFirst_iff`, `applicable_closed`, `byRank_referrersFirst`). | `create_cache_gc_plan_topology` (`GT/plans.rs:679`) requires ascending `cache_object_id` order rather than referrers-first order. | confirmed | design change |

The cache constants in `Hub.Cache.Timing.standard` were read from the code
(confirmed): inventory lease 900 s and heartbeat 300 s, cleanup page 128,
unreferenced grace 7 days, tombstone retention 30 days, deletion retry delays
from 60 s to 3600 s with at most 10 attempts, plan lifetime 900 s, presign
lifetime 300 s with a 60 s grace, ticket lifetime 360 s, and prune horizons
of 14 and 30 days.

## Replication

For this group the definition of the `CopyObject` storage-work operation
(`crates/hub/aos-hub-db/src/storage_work.rs:282-300`: source placement and
resource version, path, expected size, expected ETag) and the header of
`crates/hub/aos-hub-db/src/storage_authority/external_object/copy.rs:1-22`
(the retained original of a placement copy: source object version, tag,
bytes, optional guard stamp) were opened and read. Nothing else in the copy
code was read, so every entry below is **reported**: what the specification
requires is known, and whether the code differs is not.

One decision of the specification already matches what was read: a transfer
compares the source with the identity the inventory reviewed, and the
operation carries an expected tag and size the worker must observe. The
model proves the comparison cannot fail while the Hub is the only writer
(`source_unchanged`, `transfer_enabled`); it is kept as a guard against a
foreign writer.

### CACHE-31 Placement copies now take write tickets fail-closed, but lack copy rows and read-back on abort

- **Requires.** A copy is an upload under a write ticket on the destination:
  beginning a copy is a ticket begin on the destination key plus a copy
  row, the transfer is the upload under that ticket, and completion,
  recovery, and abort are the ticket's own. Repair of a placement that lost
  an object is the same copy; there is no separate repair path.
- **Code today.** `begin_cache_replication_write_ticket`
  (`GT/write_tickets.rs:1705`) now fails closed on write-pin failures rather
  than falling back to unticketed copies (`crates/hub/aos-hub-service/src/placement_scan.rs`).
  The remaining gap is that there is no dedicated copy row coupled to the
  ticket ([CACHE-36](#cache-36-the-lifetime-of-a-copys-record-is-not-tied-to-its-ticket)),
  and failed copy aborts do not perform provider read-back before releasing
  the ticket.
- **Status.** confirmed.
- **Consequence.** Replicated copies are now fenced by destination write
  tickets against concurrent collection, while copy-row coupling and
  abort-time read-back remain open.
- **Support.** `cache_reachable`, `copy_never_breaks_closure`,
  `copy_within_quota`, `copy_ticket_fences`, `object_can_be_repaired`;
  vectors `cache-replication/copy-crash-after-transfer-recovered`,
  `cache-replication/copy-aborted-then-retried`, and
  `cache-replication/repair-after-landed-deletion-and-revival`.
- **Kind.** correctness.

### CACHE-32 Placement copies order archives and references first, but ticket begin does not verify destination presence

- **Requires.** A copied narinfo is admitted only after its archive and the
  narinfo of every store path it refers to are stored on the destination and
  not being deleted. A store path is therefore copied archive first and
  references first.
- **Code today.** `placement_scan.rs` now copies `nar/` objects before
  `*.narinfo` and orders `.narinfo` metadata references-first. Client uploads
  enforce destination NAR and reference presence (`CACHE-9` / `CACHE-20`, now
  conforming), while `begin_cache_replication_write_ticket`
  (`GT/write_tickets.rs:1929`) still does not verify in SQL that the
  referenced NAR and dependency narinfos are already `present` and not
  deleting on the destination placement.
- **Status.** confirmed.
- **Consequence.** Scanner copy order now preserves closure topologically,
  while SQL-level admission enforcement on destination presence remains open.
- **Support.** counterexample `bare_copy_serves_narinfo_without_nar` and
  `bare_copy_refused`; `copy_never_breaks_closure`,
  `closure_can_be_repaired`; vectors
  `cache-replication/narinfo-before-archive-refused`,
  `cache-replication/narinfo-before-archive-weak`, and
  `cache-replication/closure-of-two-paths-repaired-onto-third-placement`.
- **Kind.** correctness.

### CACHE-34 A copy's source is enumerated from live listing rather than verified inventory verdict

- **Requires.** A copy begins only when the source's presence row is
  `present` and no ticket may have changed the key since, so the copy has a
  reviewed identity to compare. Two copies of one key therefore wait for an
  inventory between them: one writer per key until covered.
- **Code today.** `placement_scan.rs` enumerates the source via live
  `list_page` without requiring source `state = 'present'` and no active or
  uncovered ticket on the source key.
- **Status.** confirmed.
- **Consequence.** A copy can start from a source an upload is still
  changing, and the destination then holds content no inventory reviewed.
- **Support.** `transferred_is_source`, `source_unchanged`,
  `copy_can_complete`; vectors `cache-replication/copy-begin-refusals` and
  `cache-replication/three-placements-fan-out`.
- **Kind.** design change.

### CACHE-36 The lifetime of a copy's record is not tied to its ticket

- **Requires.** The copy row lives exactly as long as its ticket is active:
  the transaction that takes the ticket out of `active` deletes the row.
- **Code today.** There is no per-object copy row atomically tied to the
  active write ticket in `GT/write_tickets.rs` or `placement_scan.rs`.
- **Status.** confirmed.
- **Consequence.** A copy record that outlives its ticket could attach to a
  later ticket that reuses the identity after pruning.
- **Support.** `copies_can_end`, `Inv.reach` in
  `Hub.Cache.ReplicateInvariant`; vector
  `cache-replication/copy-aborted-then-retried`.
- **Kind.** lifetime.

## Multipart uploads

### CACHE-40 PossiblyCompleted multipart aborts now settle immutable objects, while mutable pointers still refuse

- **Requires.** The race between an abort and a completion is decided by the
  ticket. If the completion landed, the object is written under the
  still-active ticket and is charged when the ticket is completed or
  recovered. If it did not, the completion finds no session. A completion
  consumes its session and its request, so it writes at most once, and a
  lost completion reply is resolved by observing the written ticket, with no
  second write.
- **Code today.** Both registry multipart abort (`UH`) and binary cache
  `abort_upload` (`uploads_mutations_complete_upload.rs:249`) now handle
  `PossiblyCompleted` by reading back immutable bytes and recording presence
  and `org_usage` quota when the completed object materialized, and binary
  cache multipart uploads now have dedicated `cache_multipart_uploads` rows
  (`CACHE-38`, now conforming). The remaining gap is that `mutable_pointer`
  `PossiblyCompleted` aborts still refuse.
- **Status.** confirmed.
- **Consequence.** Immutable multipart aborts racing completion now settle
  cleanly with presence and quota recorded, while mutable-pointer races
  remain open.
- **Support.** `completeLand_consumes`, `completeLand_once`,
  `written_refuses_completeLand`, `completed_after_land`,
  `upload_can_settle`; counterexample `unconsumed_completion_writes_twice`
  and `unconsumed_completion_refused`; vectors
  `cache-multipart/abort-races-completion-completion-first`,
  `cache-multipart/abort-races-completion-abort-first`, and
  `cache-multipart/lost-complete-reply-retried`.
- **Kind.** lifetime.

### CACHE-41 An abort that cannot be confirmed is not held against the quota

- **Requires.** The quota is enforced in one place, the pipeline. Its state
  has a counter of held bytes: bytes of provider uploads whose abort could
  not be confirmed. Giving an upload up holds the row's size, writes a
  part-leak record, and recovers the ticket, and is refused unless reserved
  plus committed plus held bytes plus the row's size fits the quota. It also
  requires both requests closed, so nothing lands under the released
  ticket. Every admission counts held bytes. Settling the record, once the
  session is observed gone, returns them. Held bytes change by no other
  step.
- **Code today.** `cache_multipart_uploads` now records `leaked_bytes` via
  `give_up_cache_multipart_upload` (`GT/write_tickets.rs:2749`), but
  pipeline admission does not yet enforce a separate held-bytes headroom
  counter on give-up or settle leaked multipart part sessions back into
  quota once observed absent.
- **Status.** reported.
- **Consequence.** Parts of an upload whose abort the provider never
  confirmed are not yet counted as a dedicated held-bytes ceiling across
  subsequent admissions.
- **Support.** `accounted`, `stored_within_quota`, `leak_can_settle`,
  `held_same`, `spend_le`, `quota_never_exceeded`; vectors
  `cache-multipart/give-up-leak-then-settle`,
  `cache-multipart/give-up-needs-headroom`, and
  `cache-tickets/held-bytes-fill-quota`.
- **Kind.** design change.

### CACHE-42 Closing a create or complete request is not a clock guard

- **Requires.** The upload row records when the signatures of its create
  and complete requests expire: the dispatch reading plus the request
  lifetime. Closing either request carries the closer's own reading and is
  refused until that reading is at least the expiry plus the skew bound.
  The Hub never re-sends either request under another signature. Recording
  a completion does not close the complete request, so a completed row is
  pruned only after that request's signature has expired.
- **Code today.** `cache_multipart_uploads` now records `create_expires_at` /
  `complete_expires_at` and enforces expiry + skew waits on
  `close_cache_multipart_create_request` (`GT/write_tickets.rs:2547`) and
  `close_cache_multipart_complete_request` (`:2580`), while provider-side
  signed-complete request expiry qualification across all backends and
  pruning-after-complete-expiry enforcement remain to be verified.
- **Status.** reported.
- **Consequence.** Uninitialized create aborts now wait out
  `create_expires_at + CACHE_GC_CLOCK_SKEW_SECS`, while full provider-side
  complete-signature expiry qualification remains open.
- **Support.** `early_confirm_leaves_session`, `early_confirm_refused`,
  `settled_can_prune`, `Timing.standard_valid`; vectors
  `cache-multipart/lost-create-reply-settled-by-abort` and
  `cache-multipart/abort-races-completion-abort-first`.
- **Kind.** design change.

### CACHE-43 Declared parts are not bounded by the ticket's reservation

- **Requires.** A part is declared, with its size and digest, before its
  URL is issued, and the declared sizes of an upload are bounded by the
  ticket's reservation at issue. The reservation therefore covers the whole
  session with no quota operation per part. A completion is accepted only
  when the session holds exactly the declared parts.
- **Code today.** `cache_multipart_uploads` carries
  `CHECK(declared_parts_bytes <= declared_size)`, but per-part digest
  binding before URL issuance and completion verification against exact
  declared-part digests were not verified end-to-end.
- **Status.** reported.
- **Consequence.** A completion could assemble an object from a part whose
  digest was not bound before URL issuance.
- **Support.** `session_covered`, `stored_le`, `ready_can_complete`;
  counterexample `unbound_digest_stores_undeclared`,
  `unbound_digest_completes`, and `unbound_digest_refused`; vectors
  `cache-multipart/refusals-begin-and-parts`,
  `cache-multipart/wrong-digest-part`, and
  `cache-multipart/relaxed-unbound-digest-completes`.
- **Kind.** design change.

The multipart lifetimes in `Hub.Cache.Multipart.Timing.standard` were read
from the registry publication constants (confirmed): upload lifetime
86400 s (`REGISTRY_PUBLICATION_UPLOAD_TTL_SECS`,
`crates/hub/aos-hub-service/src/service.rs:1251`) and signed-request
lifetime 3600 s (`INTERNAL_UPLOAD_AUTH_TTL_SECS`, `service.rs:136`). The
part-count limit of 10000 (`service.rs:1252`) and the part claim time of
300 s (`service.rs:1253`) are not modelled.

## Conforming

These parts of the code now match the specification. All are confirmed.

- **Lock-first collection apply on PostgreSQL and MySQL (formerly `CACHE-1`).**
  `cache_gc_plan_apply_prefix_statements` (`GT/plans.rs`) locks and advances
  `cache_gc_state` in its first statement before inserting into
  `cache_gc_apply_claims` with `NOT EXISTS` over `cache_write_tickets`,
  serializing apply against `begin_cache_write_ticket` under `READ COMMITTED`
  on both PostgreSQL and MySQL (`lockFirst_exclusive`; see
  [sql.md](sql.md#conforming)).
- **Covered-only pruning of completed write tickets (formerly `CACHE-4`).**
  `prune_terminal_cache_write_ticket_parts` and
  `prune_terminal_cache_write_tickets` (`RP:694-775`) require
  `covered_inventory_generation IS NOT NULL` before pruning `completed`
  tickets, while pruning `aborted` and `failed` tickets past cutoff
  (`Ticket.prunable_not_holds`, `cache-tickets/prune-uncovered-refused`).
- **Top-down referrer-closed GC plan check (formerly `CACHE-11`).**
  `build_cache_gc_plan_topology` (`GT/plans.rs:2503`) and
  `create_cache_gc_plan_topology` (`GT/plans.rs:679`) check
  `cache_object_references` and refuse plans that would delete cache objects
  referenced by live unplanned store paths (`apply_leaves_no_dangling`).
- **Registry index advance bumps the cache epoch (formerly `CACHE-13`).**
  Advancing a registry index snapshot updates `cache_gc_state.epoch` and
  `root_generation` in the same transaction for every linked binary cache
  (`crates/hub/aos-hub-db/src/db/queries/registries/index_helpers.rs:798-826`,
  `root_change_then_apply_refused`).
- **Children-first pruning of old GC plans (formerly `CACHE-14`).**
  `prune_old_cache_gc_plans` (`RP:981-1047`) deletes non-cascading child and
  grandchild tables (`cache_gc_action_dependencies`,
  `cache_gc_plan_object_actions`, `cache_gc_apply_assertions`,
  `cache_gc_plan_build_assertions`, `cache_gc_apply_claims`,
  `cache_gc_plan_objects`, `cache_gc_plan_actions`,
  `cache_gc_first_sweep_acknowledgements`) before deleting `cache_gc_plans`
  (`cache-deletion/prune-children-before-parents`).
- **Mutually exclusive reclaimed and leaked byte accounting (formerly
  `CACHE-17`).** `SCHEMA:3414-3415`, `:3436-3438` and `GT/accounting.rs:84-93`
  enforce mutually exclusive `CHECK` constraints on
  `confirmed_reclaimed_bytes` vs `leaked_bytes` and derive totals by `SUM`
  over job rows (`counted_at_most_once`).
- **Closure-present, deletion-free `.narinfo` write-ticket admission
  (formerly `CACHE-9`, `CACHE-10`, and `CACHE-20`).**
  `assert_cache_narinfo_dependencies_present` (`GT/write_tickets.rs:245`) and
  `begin_cache_write_ticket` (`:47`), wired through `UH` and
  `uploads_mutations_upload_cache_object.rs`, require the target NAR and
  declared `References` `.narinfo`s to be `present` on the placement with no
  active deletion job or in-flight deletion receipt (`served_narinfo_has_nar`,
  `begin_checks_references`, `served_closure_present`).
- **Top-down referrer-checked deletion jobs with cross-plan blocking and
  dead-prerequisite cascading (formerly `CACHE-8`, `CACHE-22`, and
  `CACHE-24`).** `claim_cache_gc_deletion_job` (`GT/deletion_jobs.rs:26`)
  enforces claim-time referrer checks for both `phase = 'narinfo'` and
  `phase = 'nar'`; `apply_cache_gc_plan_topology` (`GT/plans.rs:1840-1863`)
  and `GT/deletion_jobs.rs` enforce cross-plan referrer/sharer blocking and
  unblocking; and `abandon_blocked_cache_gc_dependents`
  (`GT/deletion_jobs.rs:1311`, wired into `CacheGcDeletionController::run_due`
  at `crates/hub/aos-hub-service/src/gc_controller.rs:62`, `:88` and
  `abandon_cache_gc_deletion_job` at `GT/deletion_jobs.rs:813`) clears
  `active_slot` on dependents of exhausted or abandoned prerequisites so
  future inventories are never wedged (`dependency_deleted_last`,
  `deletion_can_drain`).
- **Stale retention-refresh reaping and monotonic retention-lease renewal
  (formerly `CACHE-12` and `CACHE-21`).** `reap_stale_cache_retention_refreshes`
  (`GT/retention.rs:657`, wired into `CacheGcDeletionController::run_due` at
  `gc_controller.rs:66`) reaps stale `building` retention refreshes, and
  `renew_retention_lease_topology` (`GT/retention.rs:902-945`) preserves
  `prior.begins_at` and enforces `expires_at >= prior.expires_at`
  (`Roots.crashed_refresh_can_be_reaped`, `Roots.renew_keeps_rooting`).
- **Mark begin and scoped apply write-ticket isolation (formerly `CACHE-23`).**
  `begin_cache_gc_generation` (`GT/plans.rs:1277-1305`) no longer waits for
  unrelated cache write tickets, and `apply_cache_gc_plan_topology`
  (`GT/plans.rs:1737`) scopes ticket guards to keys overlapping the plan's
  candidates, referrers, dependencies, or actions.
- **Reserved replication write-ticket isolation (formerly `CACHE-35`).**
  `CACHE_REPLICATION_WRITE_TICKET_PREFIX = "repl:"` and
  `is_replication_cache_write_ticket_id` (`GT/write_tickets.rs:20-25`,
  `:684`, `:1929`, `uploads_mutations_upload_cache_object.rs`) prevent client
  uploads from reusing or completing replication tickets
  (`transferred_is_source`).
- **Completeness invalidation on `.narinfo` tombstone or deletion (formerly
  `CACHE-37`).** `apply_cache_gc_plan_topology` (`GT/plans.rs:2050-2055`) and
  `succeed_cache_gc_deletion_job` (`GT/deletion_jobs.rs`) conservatively
  downgrade `surface_placement_observations.completeness` from `'complete'`
  to `'partial'` whenever a `.narinfo` is tombstoned or deleted
  (`complete_holds_closure`, `mark_dropped_with_object`).
- **In-flight deletion settlement wait before inventory and same-key ticket
  admission (formerly `CACHE-2`).** Migration 0022
  (`crates/hub/aos-hub-db/src/db/migration-0022-cache-gc-leases-leaks-multipart.sql:12-16`,
  schema generation 31) adds `settlement_expires_at` and `settled_at` on
  `object_deletion_attempt_receipts`; `CACHE_GC_DELETE_SETTLEMENT_WAIT_SECS`
  (`GT/deletion_jobs.rs:19-28`) and `settle_expired_object_deletion_receipts`
  (`:2101`, driven by `gc_controller.rs`) enforce arrival-bound settlement
  before `begin_cache_inventory_topology` (`GT/inventory.rs:460`),
  `publish_cache_inventory_topology` (`:1139`), and same-key
  `begin_cache_write_ticket` (`GT/write_tickets.rs:52`, `stale_scan_refused`;
  provider-level arrival-bound qualification remains under
  [EFF-2](effects.md#eff-2-settlement-needs-an-established-bound-on-late-arrival)).
- **Owner-fenced durable leases on cache deletion jobs (formerly `CACHE-7`).**
  Migration 0022 (`migration-0022-cache-gc-leases-leaks-multipart.sql:4-10`)
  adds `lease_owner`, `lease_expires_at`, `claim_epoch`, and `max_claims` on
  `object_deletion_jobs`; `claim_cache_gc_deletion_job_owned`
  (`GT/deletion_jobs.rs:78`), `heartbeat_cache_gc_deletion_job` (`:341`),
  `succeed_cache_gc_deletion_job_owned` (`:422`),
  `fail_cache_gc_deletion_job_owned` (`:895`), and
  `record_object_deletion_attempt_response_owned` (`:1692`) fence workers by
  owner and claim epoch; `reclaim_stale_cache_gc_deletion_jobs` (`:1847`)
  reclaims expired leases preserving `attempt_count` and `request_id` under
  `max_claims`; and `abandon_cache_gc_deletion_job` (`:1208`) also exits
  `'running'` jobs (`deletion_can_drain`, `claim_accepted`, `job_step`).
- **Per-location quota charge ledger and unique durable leak records (formerly
  `CACHE-18`, `CACHE-26`, `CACHE-29`, and `CACHE-33`).** Migration 0022
  (`migration-0022-cache-gc-leases-leaks-multipart.sql:18-49`) adds
  `cache_location_quota_charges` and `cache_gc_leaks` (both
  `PRIMARY KEY(cache_id, placement_id, object_key)`); ticket completion and
  replication (`GT/write_tickets.rs:985`, `:1052`, `:1882`, `:2451`, `:2817`)
  record per-location charges, confirmed deletions discharge them
  (`GT/deletion_jobs.rs:655`), dead/abandoned jobs upsert one durable leak
  record per location outliving job pruning, and empty-inventory settlement
  (`GT/inventory.rs:1697`) plus observed-empty operator write-off
  (`write_off_cache_gc_leak`, `GT/deletion_jobs.rs:2228`) reclaim settled
  leaks (`quota_exact`, `leak_unique`, `death_writes_leak`,
  `leak_outlives_job`).
- **Non-starving inventory begin and publish with active write-ticket
  carry-over (formerly `CACHE-19`).** Active write-ticket gates are removed
  from `begin_cache_inventory_topology` (`GT/inventory.rs:460`) and
  `publish_cache_inventory_topology` (`:1139`), so concurrent uploads carry
  over to the next generation without starving inventory scans
  (`publish_reachable`, `inventory_begin_reachable`).
- **Dedicated cache multipart upload rows and signed-create expiry wait on
  uninitialized abort (formerly `CACHE-38` and `CACHE-39`).** Migration 0022
  (`migration-0022-cache-gc-leases-leaks-multipart.sql:51-88`) adds
  `cache_multipart_uploads`; `cache_multipart_upload` (`GT/write_tickets.rs:2488`),
  `begin_cache_multipart_abort` (`:2518`),
  `close_cache_multipart_create_request` (`:2547`),
  `close_cache_multipart_complete_request` (`:2580`),
  `settle_cache_multipart_completed` (`:2612`),
  `confirm_cache_multipart_abort` (`:2646`), and
  `give_up_cache_multipart_upload` (`:2749`) fence ticket recovery/abort
  while unsettled and enforce `create_expires_at + CACHE_GC_CLOCK_SKEW_SECS`
  wait before confirming uninitialized aborts
  (`unsettled_refuses_release`, `early_confirm_refused`, `upload_can_settle`).
