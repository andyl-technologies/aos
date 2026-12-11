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

### CACHE-2 Scan and deletion serialize on cache_gc_state, but stale-scan reactivation and in-flight delete settlement remain open

- **Requires.** Scan and deletion are exclusive phases: no inventory begins
  while a deletion job is unfinished or a delete request may still land, and
  no apply or job claim happens while an inventory builds.
- **Code today.** `begin_cache_inventory_topology` (`GT/inventory.rs:459`),
  `apply_cache_gc_plan_topology` (`GT/plans.rs:1740`), and deletion job claim
  now serialize on `cache_gc_state`, and `apply_cache_gc_plan_topology`
  blocks while an inventory is `'building'`. The remaining gap is that there
  is still no in-flight delete settlement check before inventory begin, and a
  stale scan can still reactivate tombstoned rows on publish.
- **Status.** confirmed.
- **Consequence.** Apply and inventory begin no longer overlap via write
  skew, but an in-flight delete landing after an inventory observation can
  still race publish reactivation.
- **Support.** counterexample `stale_scan_resurrects` and
  `stale_scan_refused`; vectors `cache-inventory/stale-scan-resurrects-weak`,
  `cache-inventory/stale-scan-strict-refused`, and
  `cache-inventory/inventory-waits-for-deletion-to-drain`.
- **Kind.** correctness.

### CACHE-7 Deletion jobs now hide fresh running jobs and reclaim stale jobs, but still lack owner/lease columns

- **Requires.** Deletion jobs are durable job rows with an owner, a lease,
  and a claim number.
- **Code today.** `list_runnable_object_deletion_jobs`
  (`GT/deletion_jobs.rs:816`) now excludes fresh in-flight `'running'` jobs
  so concurrent replicas do not duplicate backend DELETEs, and
  `reclaim_stale_cache_gc_deletion_jobs` (`GT/deletion_jobs.rs:1010`)
  reclaims timed-out `'running'` jobs and cascades `'blocked'` status on
  exhaustion. The remaining gap is that `object_deletion_jobs`
  (`SCHEMA:3390`) still has no `owner_token`, `lease_expires_at`, or claim
  epoch column, reclaim increments `attempt_count` and mints a fresh
  `request_id` ([CO-14](coordination.md#co-14-request-identity-is-per-delivery-not-per-attempt-and-deletion-reclaim-burns-attempt-count)),
  and manual `abandon` still excludes `'running'` jobs.
- **Status.** confirmed.
- **Consequence.** Concurrent duplicate DELETEs and permanently wedged
  running jobs are closed, but without an owner token and claim counter a
  reclaimed worker is not fenced and crash reclaims consume retry attempts.
- **Support.** `deletion_can_drain`, `claim_accepted`, `job_step`,
  `claimed_receipt`; `claimed_can_exit` in `Hub.Job`; vectors
  `cache-deletion/crash-after-send-reclaims-same-request` and
  `cache-deletion/stale-owner-refused-after-takeover`.
- **Kind.** lifetime.

### CACHE-8 Intra-plan referrer edges and blocked cascades exist, but blocked jobs retain active_slot

- **Requires.** A NAR deletion job is created only when every catalogued
  sharer is tombstoned, waits for the narinfo jobs to succeed, and re-checks
  at claim that every sharer's narinfo is recorded missing on that placement;
  the same dependency graph orders inter-path dependencies after their
  referrers and cascades dead prerequisites.
- **Code today.** `cache_gc_action_dependencies` now includes both
  NAR-under-narinfo edges and intra-plan `narinfo -> narinfo` referrer
  edges, and exhausted stale reclaim cascades `'blocked'` status to
  dependents (`GT/deletion_jobs.rs:1010`). The remaining gap is that
  `claim_cache_gc_deletion_job` has no claim-time referrer check for
  `phase = 'narinfo'` ([CACHE-22](#cache-22-claim-time-referrer-checks-are-not-enforced-for-narinfo-jobs)),
  edges are intra-plan only, and blocked dependents still retain
  `active_slot = 1` instead of transitioning to a terminal dead state,
  blocking `begin_cache_inventory_topology` until manual abandonment
  ([CACHE-24](#cache-24-top-down-deletion-is-not-in-the-job-graph)).
- **Status.** confirmed.
- **Consequence.** Intra-plan referrer ordering and blocked cascading now
  hold, but blocked dependents still pin `active_slot = 1` and require manual
  abandonment before the next inventory can begin.
- **Support.** counterexample `lax_dependency_serves_narinfo_without_nar` and
  `lax_dependency_refused`; `served_narinfo_has_nar`; vectors
  `cache-deletion/abandoned-narinfo-lax-dependency-orphans-narinfo` and
  `cache-gc/shared-nar-waits-for-every-sharer`.
- **Kind.** correctness.

### CACHE-18 Confirmed deletions return quota, but there is no per-location charge or leak ledger

- **Requires.** Committed quota is the total of a per-location ledger. A
  written ticket charges its location on completion, replacing the previous
  charge; an unwritten recovery charges nothing. The step that records a
  confirmed deletion discharges the location. Abandoned bytes stay charged
  until the location is found empty, by an inventory or by an operator's
  write-off; see
  [CACHE-26](#cache-26-a-dead-deletion-job-leaves-no-durable-leak-record).
  Every location with no upload in progress is charged exactly the size of
  the object stored there.
- **Code today.** `succeed_cache_gc_deletion_job` (`GT/deletion_jobs.rs:155`)
  now decrements `org_usage.used_bytes` (clamping at zero, ordered before
  guarded deletion rows per `hubRank`). The remaining gap is that there is no
  per-location charge ledger, and leaked/abandoned bytes are never reclaimed
  by later inventory observations or operator write-offs ([CACHE-26](#cache-26-a-dead-deletion-job-leaves-no-durable-leak-record)).
- **Status.** confirmed.
- **Consequence.** Confirmed GC deletions now return quota to `org_usage`,
  but leaked/abandoned bytes remain charged indefinitely.
- **Support.** `confirmed_deletion_discharges_once`,
  `unconfirmed_keeps_charge`, `quota_never_exceeded`, `charge_explained`,
  `charge_exact`, `quota_equation`, `quota_exact`, `succeeded_cleared`;
  vectors `cache-deletion/confirmed-deletion-returns-quota-once` and
  `cache-deletion/landed-delete-charged-until-recorded`.
- **Kind.** lifetime.

### CACHE-19 A steady stream of uploads starves the inventory

- **Requires.** Publication does not wait for uploads: it covers tickets
  completed before the attempt began, and active and later tickets carry
  over. Ticket admission does not read the inventory.
- **Code today.** Inventory begin requires no active ticket
  (`GT:5551-5596`).
- **Status.** confirmed.
- **Consequence.** Under continuous uploads no inventory ever begins, so
  nothing downstream of it (coverage, marks, collection) proceeds.
- **Support.** `publish_reachable`, `inventory_begin_reachable`,
  `begin_ignores_inventory`; vectors
  `cache-inventory/publish-with-active-ticket-carries-over` and
  `cache-inventory/late-ticket-covered-by-next-generation`.
- **Kind.** lifetime.

### CACHE-22 Claim-time referrer checks are not enforced for narinfo jobs

- **Requires.** Physical deletion is referrer-first. A deletion job for a key
  is claimable only when every catalogued path that needs the key, as its
  NAR or as a narinfo it refers to, has its narinfo recorded missing on that
  placement. The same order is carried by the job graph; see
  [CACHE-24](#cache-24-top-down-deletion-is-not-in-the-job-graph).
- **Code today.** Intra-plan `narinfo -> narinfo` dependency edges now exist
  in `cache_gc_action_dependencies`, but `claim_cache_gc_deletion_job`
  (`GT/deletion_jobs.rs`) still enforces a claim-time referrer check only
  for `phase = 'nar'` and omits it for `phase = 'narinfo'`.
- **Status.** confirmed.
- **Consequence.** Cross-plan or un-edged referrers are not re-verified at
  claim time before deleting a referenced `narinfo`.
- **Support.** `dependency_deleted_last`, `served_closure_present`;
  counterexample `bottom_up_serves_broken_closure` and `bottom_up_refused`;
  vector `cache-deletion/dependency-deleted-after-referrer`.
- **Kind.** correctness.

### CACHE-23 Apply waits for every ticket in the cache

- **Requires.** Beginning a mark does not wait for tickets, and an apply is
  never refused for a ticket; see
  [CACHE-27](#cache-27-apply-is-all-or-nothing-across-its-candidates).
- **Code today.** Apply requires no active or uncovered ticket in the whole
  cache (`GT:7131-7135`).
- **Status.** confirmed.
- **Consequence.** Under a steady stream of uploads no apply is ever
  admitted, so nothing is collected.
- **Support.** `apply_never_waits_for_tickets`, `collection_can_apply`,
  `unrooted_can_be_reclaimed`; vectors
  `cache-gc/apply-skips-ticketed-candidate-and-its-references` and
  `cache-gc/mark-with-active-ticket`.
- **Kind.** lifetime.

### CACHE-24 Top-down deletion is not in the job graph

- **Requires.** A deletion job's prerequisites are the narinfo jobs, on its
  placement, of every store path that needs its key. A job is created only
  where its key is clear: every such path is tombstoned, and its narinfo
  there is recorded missing or is under an unfinished job, which becomes a
  prerequisite. Jobs are created in order, referrers first, each against the
  table that already holds the earlier ones, so a prerequisite always exists
  and a reference cycle never becomes a prerequisite cycle. A dead
  prerequisite cascades its dependents dead. The claim-time check of
  [CACHE-22](#cache-22-claim-time-referrer-checks-are-not-enforced-for-narinfo-jobs)
  stays. Where a key is not clear no job is created in that apply; the next
  inventory finds the bytes again, and every apply retries the archives of
  existing tombstones.
- **Code today.** Only the NAR-under-narinfo edge exists (`GT:3789-3800`),
  requiring `prior.state = 'succeeded'` and leaving dependents `blocked` when
  a prerequisite is abandoned (`GT:7883-7901`); inter-path referrer edges and
  dead-prerequisite cascading are absent; see
  [CACHE-8](#cache-8-intra-plan-referrer-edges-and-blocked-cascades-exist-but-blocked-jobs-retain-active_slot).
- **Status.** confirmed.
- **Consequence.** With the claim-time check alone, a dependency's job whose
  referrer's deletion was given up can never be claimed and never ends, and
  an inventory may not begin while a deletion job is unfinished. The edge
  and the cascade are what let deletion drain without an operator.
- **Support.** `Sched.reach`, `claim_accepted`, `deletion_can_drain`,
  `jobs_can_succeed`, `inventory_begin_reachable`, `keyJobs_cover`,
  `sweep_cover`, `tombstones_can_be_reaped`; vectors
  `cache-deletion/dependency-deleted-after-referrer` and
  `cache-deletion/leaked-archive-retried-by-later-apply-then-reaped`.
- **Kind.** design change.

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

### CACHE-26 A dead deletion job leaves no durable leak record

- **Requires.** The step that records a job dead writes a leak record
  (location, bytes, reason) in the same transaction. Pruning the job row
  does not touch it. The record is consumed only by an observation of its
  location: a publication that observed the location with no ticket on the
  key since, which returns the charge only if it found the location empty,
  or an operator's write-off, which is refused unless the location is empty.
  Every location an apply marked for deletion then has an unfinished job, a
  leak record, nothing stored and nothing charged, or an upload on its key,
  on each placement separately.
- **Code today.** Reported to have no leak record; leaked/abandoned bytes
  remain charged, as in
  [CACHE-18](#cache-18-confirmed-deletions-return-quota-but-there-is-no-per-location-charge-or-leak-ledger).
- **Status.** reported.
- **Consequence.** Once a dead job row is pruned nothing on record says why
  its bytes are charged, and a write-off keyed on the job row alone could
  return the charge of bytes that are still stored.
- **Support.** `death_writes_leak`, `leak_outlives_job`,
  `prune_keeps_charges`, `charge_explained`, `write_off_needs_leak`,
  `deleting_followed`, `given_up_leaves_leak`; vector
  `cache-deletion/leak-settled-by-write-off-or-inventory`.
- **Kind.** lifetime.

### CACHE-27 Apply is all-or-nothing across its candidates

- **Requires.** An apply drops each candidate that a holding ticket guards,
  on its narinfo or its archive, and everything such a candidate refers to,
  and records them as skipped. It creates no job for a held key. The apply
  is never refused for a ticket.
- **Code today.** The whole-cache gate of
  [CACHE-23](#cache-23-apply-waits-for-every-ticket-in-the-cache).
- **Status.** confirmed for the gate.
- **Consequence.** One upload anywhere in the cache holds back the whole
  collection.
- **Support.** `apply_spares_ticketed`, `apply_leaves_no_dangling`,
  `apply_never_waits_for_tickets`, `apply_takes_whole_plan`,
  `apply_spares_held_keys`; vector
  `cache-gc/apply-skips-ticketed-candidate-and-its-references`.
- **Kind.** design change.

### CACHE-29 The leak table needs one open record per location

- **Requires.** The leak table has one open record per placement and key.
  The transaction that records a job dead upserts it: a record already open
  for the location is replaced, with the dying job's reviewed size. The
  record is what the location is still charged for a deletion that was
  given up, one number per location, so that a sum over the table counts no
  location twice. Under the specification the upsert never finds a record
  to replace, because a location with an open leak record has no unfinished
  deletion job; the unique key makes an implementation correct without
  relying on that.
- **Code today.** Reported to have no leak record, as
  [CACHE-26](#cache-26-a-dead-deletion-job-leaves-no-durable-leak-record).
- **Status.** reported.
- **Consequence.** With two open records for one location, the bytes owed
  for given-up deletions are counted twice, and the committed counter cannot
  be checked against stored bytes, open leak records, and deletions in
  progress.
- **Support.** `leak_unique`, `leak_excludes_job`, `residual_exact`,
  `charge_split`, `quota_exact`, `mem_recordLeaks`, `recordLeaks_keeps`;
  vector `cache-deletion/leak-record-carries-the-residual-charge`.
- **Kind.** design change.

Smaller items:

| Item | Requires | Code today | Status | Kind |
| --- | --- | --- | --- | --- |
| CACHE-3 | A ticket is covered by an inventory attempt that began after it completed, compared by attempt counter (`Stamped.reach`). | Compared by wall clock, `finished_at <= created_at` (`GT:6556-6568`): two clocks. | confirmed | correctness |
| CACHE-5 | A delete is conditional on the upload version (`etag_only_deletes_fresh_upload`, `exact_identity_spares_fresh_upload`). | External and R2 deletes are reported to require a provider version and a strong ETag (`crates/hub/aos-hub-native/src/storage_work/external_delete.rs`, `GT:10003-10006`); other backends fall back to ETag, hash, and size (`crates/hub/aos-hub-service/src/surface_write.rs:50-59`). See [EFF-5](effects.md#eff-5-guarded-r2-and-s3-deletes-now-enforce-version-checks-while-incarnation-based-guards-and-other-backends-remain-open). | reported | correctness |
| CACHE-6 | Mark completion compares the epoch its roots were read at; a mark with coverage errors may complete but stamps nothing and supports no plan or apply (`live_root_query_collects_rooted`, `tombstoned_root_blocks_apply`). | `complete_cache_gc_generation` (`GT/plans.rs`) queries live `staged_store_closure` instead of frozen begin-time roots and refuses completion outright on coverage errors. | confirmed | correctness |
| CACHE-9 | A narinfo ticket is admitted only if its NAR is stored on the placement and not being deleted, and the ticket guards its own key and the NAR it names (`served_narinfo_has_nar`). | `begin_cache_write_ticket` (`GT/write_tickets.rs:70-116`) does not check that the NAR is `present` and not being deleted, nor guard the NAR key. | confirmed | correctness |
| CACHE-10 | Ticket begin is refused for a key, and for a narinfo's NAR key, with an unfinished deletion job or a delete request in flight. | `begin_cache_write_ticket` (`GT/write_tickets.rs:110-115`) checks active deletion jobs on its own `object_key` only, not a narinfo's NAR key or in-flight deletes. | confirmed | correctness |
| CACHE-12 | A retention refresh holds a lease and is reaped on expiry (`Roots.crashed_refresh_can_be_reaped`). | No lease, owner, or expiry column (`SCHEMA:2122-2160`). | confirmed | lifetime |
| CACHE-15 | Publication computes the catalog from staged observations plus covered tickets; the scanner supplies no object list (`discovered_catalogued`). | `publish_cache_inventory_topology` (`GT/inventory.rs`) uses scanner-staged candidates and forbids active tickets instead of observations + covered tickets. | confirmed | correctness |
| CACHE-16 | A root on a tombstoned object is accepted, revives nothing, and makes every later mark unclean until the path is republished or the root removed (`tombstoned_root_blocks_apply`). This stalls collection for the whole cache. | Missing or tombstoned roots fail `complete_cache_gc_generation` outright instead of completing an unclean mark (`GT/plans.rs`). | confirmed | design change |
| CACHE-20 | A narinfo ticket is admitted only if its NAR and the narinfo of every other store path it refers to are stored on the placement and not being deleted, and the ticket guards all of those keys. A dependency that is only ticketed does not count: bytes first (`begin_checks_references`, `served_closure_present`). | `.narinfo` upload admission (`GT/write_tickets.rs:70-116`) does not verify referenced store paths' `.narinfo`s are `present` on the placement. | confirmed | correctness |
| CACHE-21 | A lease renewal roots every cutoff the head lease roots, and an index advance on a retired subscription is refused (`Roots.renew_keeps_rooting`, `Roots.retired_index_refused`). | `renew_retention_lease_topology` (`GT/retention.rs`) advances `begins_at = now` without enforcing `expires_at >= prior.expires_at`. | confirmed | design change |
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
  `*.narinfo` and orders `.narinfo` metadata references-first. The remaining
  gap is that `begin_cache_replication_write_ticket` (`GT/write_tickets.rs:1705`)
  does not verify in SQL that the referenced NAR and dependency narinfos are
  already `present` and not deleting on the destination placement
  ([CACHE-9](#pipeline), [CACHE-20](#pipeline)).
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

### CACHE-33 Replication enforces observed-size quota ceilings without overwrite double-charging, but lacks a per-location ledger

- **Requires.** The destination ticket reserves the source object's size,
  and completion charges the destination location. Quota is charged per
  location, as in the pipeline: bytes on a second placement are bytes
  stored.
- **Code today.** `begin_cache_replication_write_ticket`
  (`GT/write_tickets.rs:1705`) and completion now enforce observed-size
  quota ceilings without fail-open bypasses or overwrite double-charging.
  The remaining gap is the absence of a per-location charge ledger shared
  with `CACHE-18`.
- **Status.** confirmed.
- **Consequence.** Replicated bytes can no longer bypass quota or
  double-charge overwrites; exact per-location accounting remains open with
  `CACHE-18`.
- **Support.** `copy_within_quota`, `quota_exact`; vector
  `cache-replication/copy-over-quota-refused`.
- **Kind.** design change.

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

### CACHE-35 Replication uses ordinary single write tickets that client uploads do not distinguish

- **Requires.** An upload under a ticket that has a copy row is refused: no
  client holds a capability to write under a copy's ticket.
- **Code today.** `begin_cache_replication_write_ticket`
  (`GT/write_tickets.rs:1705`) creates ordinary `'single'` rows in
  `cache_write_tickets`, and client upload completion (`UH`) does not refuse
  referencing a replication ticket ID.
- **Status.** confirmed.
- **Consequence.** The destination can end up holding bytes that are not the
  source's under a ticket recorded as a copy.
- **Support.** `transferred_is_source`; vector
  `cache-replication/copy-ticket-takes-no-client-upload`.
- **Kind.** correctness.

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

### CACHE-37 Completeness marks are placement-level and not dropped on narinfo tombstone/deletion

- **Requires.** A placement is marked complete for a store path only when
  the path is an active object, its narinfo's presence row on that placement
  is `present`, and no ticket may have changed it. Every pipeline
  transaction removes the marks it invalidates: the path is not
  active, or its narinfo is recorded missing on that placement. One mark
  per store path is enough because a narinfo is stored only beside its
  whole closure.
- **Code today.** Completeness is tracked at the placement level only
  (`SCHEMA:2747-2751`), and tombstoning or deleting a narinfo
  (`GT/plans.rs`, `GT/deletion_jobs.rs`) does not invalidate completeness
  marks.
- **Status.** confirmed.
- **Consequence.** A placement stays marked complete for a store path it no
  longer holds, and a reader routed by the mark is sent to a placement that
  cannot serve the path.
- **Support.** `complete_holds_closure`, `mark_dropped_with_object`;
  counterexample `kept_mark_outlives_narinfo` and `strict_drops_mark`;
  vectors `cache-replication/mark-only-when-present-and-clean`,
  `cache-replication/mark-dropped-at-tombstone`, and
  `cache-replication/mark-kept-across-revival-weak`.
- **Kind.** correctness.

## Multipart uploads

### CACHE-38 The cache has no multipart upload row

- **Requires.** A multipart upload to the cache is journaled by a
  cache-side upload row beside its write ticket. The row records the
  provider session, the declared parts, and the create and complete
  requests in flight. The ticket is the pipeline's ticket, and its
  completion, recovery, and abort are refused until the row is settled
  (completed or aborted with no session) or given up with a part-leak
  record. Ticket expiry only makes recovery eligible. A ticket identity is
  not reused while its upload row exists. The table and column names in the
  model's guard table are proposed names.
- **Code today.** The multipart tables belong to registry publications
  (`SCHEMA:4042-4066`, `registry_publication_multipart_uploads`;
  `SCHEMA:4773-4782`, parts; `SCHEMA:4784-4795`, backends). The cache upload
  path has `upload_kind IN ('single','multipart','presigned')`
  (`SCHEMA:3178`) and no cache multipart row.
- **Status.** confirmed.
- **Consequence.** A provider session's parts are bytes stored for the
  organization that no cache row names. If the ticket expires and is
  recovered while the session exists, the parts stay stored with nothing
  reserved and nothing on record.
- **Support.** `session_covered`, `stored_le`, `stored_within_quota`,
  `unsettled_refuses_release`, `released_of_settled`, `upload_can_settle`;
  counterexample `expired_release_strands_parts` and
  `expired_release_refused`; vectors `cache-multipart/accepted-path`,
  `cache-multipart/expired-ticket-held-until-settled`, and
  `cache-multipart/relaxed-expired-release-strands-parts`.
- **Kind.** lifetime.

### CACHE-39 Uninitialized multipart uploads can now abort, without waiting for signed create expiry

- **Requires.** An upload whose create reply was lost is settled, not
  refused: wait until the create request cannot land, abort whatever
  session exists, and confirm the abort only once no session can appear.
- **Code today.** Both registry multipart abort (`UH`) and binary cache
  `abort_upload`
  (`crates/hub/aos-hub-service/src/service/operations/caches/uploads_mutations_complete_upload.rs:249`)
  now allow aborting uploads with `backend_upload_id = None` rather than
  refusing them indefinitely. The remaining gap is that abort marks the row
  `'aborted'` immediately without waiting for an in-flight `create_multipart`
  request's expiry plus skew bound ([CACHE-42](#cache-42-closing-a-create-or-complete-request-is-not-a-clock-guard)).
- **Status.** confirmed.
- **Consequence.** Lost create replies no longer permanently wedge multipart
  uploads, but without the expiry wait a late create request can still land
  after abort.
- **Support.** `upload_can_settle`, `settled_can_prune`; counterexample
  `early_confirm_leaves_session` and `early_confirm_refused`; vectors
  `cache-multipart/lost-create-reply-settled-by-abort` and
  `cache-multipart/relaxed-early-confirm-leaves-session`.
- **Kind.** lifetime.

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
  and `org_usage` quota when the completed object materialized. The remaining
  gap is that `mutable_pointer` `PossiblyCompleted` aborts still refuse and
  binary cache multipart uploads still lack a dedicated upload row
  ([CACHE-38](#cache-38-the-cache-has-no-multipart-upload-row)).
- **Status.** confirmed.
- **Consequence.** Immutable multipart aborts racing completion now settle
  cleanly with presence and quota recorded, while mutable-pointer races and
  cache multipart rows remain open.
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
- **Code today.** Not in the code: there is no cache multipart row
  ([CACHE-38](#cache-38-the-cache-has-no-multipart-upload-row)), and no
  held-bytes counter was looked for.
- **Status.** reported.
- **Consequence.** Parts of an upload whose abort the provider never
  confirmed are stored and counted by nothing, so admissions can take the
  organization past its quota in stored bytes.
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
- **Code today.** Not in the code. Whether signed complete requests carry
  an expiry the provider enforces was not established.
- **Status.** reported.
- **Consequence.** A request closed early can still land: a create leaves a
  session no row will abort, and a completion writes an object under a
  ticket already released.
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
- **Code today.** Not in the code, as
  [CACHE-38](#cache-38-the-cache-has-no-multipart-upload-row).
- **Status.** reported.
- **Consequence.** A session can hold more bytes than its ticket reserved,
  or a completion can assemble an object from a part that was never
  declared.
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
