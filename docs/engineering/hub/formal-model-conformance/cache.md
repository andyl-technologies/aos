# Conformance: binary cache

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

What the model does not yet prove for this area is listed under
[Limits](../formal-model.md#limits). `GT` is
`crates/hub/aos-hub-db/src/db/gc_topology.rs`, `RP` is `crates/hub/aos-hub-db/src/db/retention_prune.rs`, and
`SCHEMA` is `crates/hub/aos-hub-db/src/db/schema.sql`. The design pages were
not consulted for this area.

### CACHE-1 Apply and ticket begin: the cache adopts lock-first

- **Requires.** Ticket begin and apply exclude each other by taking the
  `cache_gc_state` row lock first, before any absence read. Begin does not
  advance the epoch; completion does. Lock-first was chosen over an epoch
  advance per upload because the latter would invalidate outstanding plans on
  every admitted upload.
- **Code today.** As [SQL-1](sql.md#sql-1-collection-apply-and-ticket-begin-share-no-backed-exclusion):
  begin takes a no-op lock (`GT:1236`); apply's first statement
  (`GT:7071-7305`) reads tickets (`GT:7131-7135`) before the epoch
  compare-and-swap (`GT:7306-7316`).
- **Status.** confirmed.
- **Consequence.** A begin that commits between apply's read and its swap is
  not detected; a narinfo can end up served with its NAR deleted.
- **Support.** counterexample `skew_serves_narinfo_without_nar`;
  `lockFirst_exclusive`.
- **Kind.** correctness.

### CACHE-2 Scan and deletion overlap

- **Requires.** Scan and deletion are exclusive phases: no inventory begins
  while a deletion job is unfinished or a delete request may still land, and
  no apply or job claim happens while an inventory builds.
- **Code today.** Inventory begin checks only active tickets
  (`GT:5551-5596`). Publish refuses while a deletion job is unfinished
  (`GT:6233-6234`). A stale scan reactivates rows (`GT:6410-6444`). There is
  no receipt-in-flight condition, and nothing stops a claim or an apply while
  a scan is staging.
- **Status.** confirmed.
- **Consequence.** A scan that observed an object before its delete landed
  reactivates the row; the catalog then lists an object that is gone.
- **Support.** counterexample `stale_scan_resurrects`.
- **Kind.** correctness.

### CACHE-4 Finished tickets are pruned whether or not an inventory covered them

- **Requires.** Only covered or aborted tickets are pruned.
- **Code today.** Any finished ticket is pruned after 14 days (`RP:714-742`,
  `RP:24`).
- **Status.** confirmed.
- **Consequence.** An upload whose ticket was pruned before any inventory
  covered it is accounted for by nothing.
- **Support.** counterexample `pruned_ticket_orphans_upload`;
  `Ticket.prunable_not_holds`.
- **Kind.** correctness.

### CACHE-7 Running deletion jobs have no owner or lease

- **Requires.** Deletion jobs are durable job rows with an owner, a lease,
  and a claim number.
- **Code today.** `running` has no owner or lease (`SCHEMA:3390`,
  `GT:9982-10032`); abandon excludes running jobs (`GT:8123`); the controller
  re-issues a `requested` receipt
  (`crates/hub/aos-hub-service/src/gc_controller.rs:96-97`).
- **Status.** confirmed.
- **Consequence.** A job whose worker died stays running and cannot be
  abandoned; see [CO-13](coordination.md#co-13-claimed-rows-without-an-owner-or-a-reclaim-path).
- **Support.** `deletion_can_drain`, `claim_accepted`; `claimed_can_exit` in
  `Hub.Job`.
- **Kind.** lifetime.

### CACHE-8 A NAR job runs once its narinfo jobs are merely terminal

- **Requires.** A NAR deletion job is created only when every catalogued
  sharer is tombstoned, waits for the narinfo jobs to succeed, and re-checks
  at claim that every sharer's narinfo is recorded missing on that placement.
- **Code today.** The claim guard considers only catalogued objects
  (`GT:7669-7679`). That a terminal prerequisite of any outcome satisfies the
  dependency was not confirmed.
- **Status.** confirmed for the claim guard; reported for the dependency
  rule.
- **Consequence.** A NAR is deleted while a narinfo that names it is still
  served.
- **Support.** counterexample `lax_dependency_serves_narinfo_without_nar`;
  `served_narinfo_has_nar`.
- **Kind.** correctness.

### CACHE-13 A registry index advance does not advance the cache epoch

- **Requires.** Every root change advances the cache epoch, a registry index
  advance included.
- **Code today.** It does not
  (`crates/hub/aos-hub-db/src/db/queries/registries/index_helpers.rs:766-782`).
- **Status.** confirmed.
- **Consequence.** A plan computed before the index advance can apply after
  it and collect an object the new index roots.
- **Support.** `root_change_then_apply_refused`.
- **Kind.** correctness.

### CACHE-14 Plan pruning misses child tables

- **Requires.** Plans are pruned children first: object actions, action
  dependencies, apply assertions, then the plan.
- **Code today.** The prune misses three child tables (`RP:984-989`) and the
  foreign keys do not cascade (`SCHEMA:4299-4334`).
- **Status.** confirmed.
- **Consequence.** The prune fails on the foreign key, or the child rows
  accumulate.
- **Support.** vector `cache-deletion/prune-children-before-parents`.
- **Kind.** lifetime.

### CACHE-18 Deleted bytes are never returned to quota

- **Requires.** Committed quota is the total of a per-location ledger. The
  step that records a confirmed deletion discharges the location. Abandoned
  bytes stay charged until the location is found empty, by an inventory or
  by an operator's write-off; see
  [CACHE-26](#cache-26-a-dead-deletion-job-leaves-no-durable-leak-record).
- **Code today.** Usage is adjusted at completion (`GT:1987`), abort
  (`GT:2746`), and ticket reap (`GT:2790`) only;
  `succeed_cache_gc_deletion_job` (`GT:7734`) does not touch it.
- **Status.** confirmed.
- **Consequence.** Bytes a collection deleted are charged to the organization
  forever.
- **Support.** `confirmed_deletion_discharges_once`,
  `unconfirmed_keeps_charge`, `quota_never_exceeded`, `charge_explained`.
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
- **Support.** `publish_reachable`, `begin_ignores_inventory`.
- **Kind.** lifetime.

### CACHE-22 Nothing orders a dependency's deletion after its referrers

- **Requires.** Physical deletion is referrer-first. A deletion job for a key
  is claimable only when every catalogued path that needs the key, as its
  NAR or as a narinfo it refers to, has its narinfo recorded missing on that
  placement. The same order is carried by the job graph; see
  [CACHE-24](#cache-24-top-down-deletion-is-not-in-the-job-graph).
- **Code today.** The claim guard covers only the NAR-under-narinfo case
  (`GT:7669-7679`). That nothing orders a dependency's deletion after its
  referrers' follows from that reading.
- **Status.** confirmed for the claim guard.
- **Consequence.** A dependency is deleted while its referrer is still
  stored. If the referrer's deletion is then abandoned, the next inventory
  makes the referrer an active, served path with a missing dependency.
- **Support.** `dependency_deleted_last`, `served_closure_present`;
  counterexample `bottom_up_serves_broken_closure`; vector
  `cache-deletion/dependency-deleted-after-referrer`.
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
- **Support.** `apply_never_waits_for_tickets`, `collection_can_apply`;
  vector `cache-gc/apply-skips-ticketed-candidate-and-its-references`.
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
  [CACHE-22](#cache-22-nothing-orders-a-dependencys-deletion-after-its-referrers)
  stays. Where a key is not clear no job is created in that apply; the next
  inventory finds the bytes again, and every apply retries the archives of
  existing tombstones.
- **Code today.** Only the NAR-under-narinfo edge is reported to exist, and
  a terminal prerequisite is reported to satisfy it; see
  [CACHE-8](#cache-8-a-nar-job-runs-once-its-narinfo-jobs-are-merely-terminal).
- **Status.** reported.
- **Consequence.** With the claim-time check alone, a dependency's job whose
  referrer's deletion was given up can never be claimed and never ends, and
  an inventory may not begin while a deletion job is unfinished. The edge
  and the cascade are what let deletion drain without an operator.
- **Support.** `Sched.reach`, `claim_accepted`, `deletion_can_drain`,
  `inventory_begin_reachable`; vector
  `cache-deletion/dependency-deleted-after-referrer`.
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
  `publishOrphans_found`, `ticketed_orphan_kept`, `apply_jobs_condemned`;
  vectors `cache-inventory/orphan-archive-recorded-until-adopted` and
  `cache-deletion/orphan-archives-collected-after-grace`.
- **Kind.** lifetime.

### CACHE-26 A dead deletion job leaves no durable leak record

- **Requires.** The step that records a job dead writes a leak record
  (location, bytes, reason) in the same transaction. Pruning the job row
  does not touch it. The record is consumed only by an observation of its
  location: a publication that observed the location with no ticket on the
  key since, which returns the charge only if it found the location empty,
  or an operator's write-off, which is refused unless the location is empty.
- **Code today.** Reported to have no leak record; no deletion path returns
  quota, as
  [CACHE-18](#cache-18-deleted-bytes-are-never-returned-to-quota).
- **Status.** reported.
- **Consequence.** Once a dead job row is pruned nothing on record says why
  its bytes are charged, and a write-off keyed on the job row alone could
  return the charge of bytes that are still stored.
- **Support.** `death_writes_leak`, `leak_outlives_job`,
  `prune_keeps_charges`, `charge_explained`, `write_off_needs_leak`; vector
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
  `apply_never_waits_for_tickets`, `apply_takes_whole_plan`; vector
  `cache-gc/apply-skips-ticketed-candidate-and-its-references`.
- **Kind.** design change.

Smaller items:

| Item | Requires | Code today | Status | Kind |
| --- | --- | --- | --- | --- |
| CACHE-3 | A ticket is covered by an inventory attempt that began after it completed, compared by attempt counter. | Compared by wall clock, `finished_at <= created_at` (`GT:6556-6568`): two clocks. | confirmed | correctness |
| CACHE-5 | A delete is conditional on the upload version (`etag_only_deletes_fresh_upload`). | External and R2 deletes are reported to require a provider version and a strong ETag (`GT:10003-10006`); other backends fall back to ETag, hash, and size (`crates/hub/aos-hub-service/src/surface_write.rs:50-59`). See [EFF-5](effects.md#eff-5-read-compare-delete-is-safe-only-under-the-keys-guard). | reported | correctness |
| CACHE-6 | Mark completion compares the epoch its roots were read at; a mark with coverage errors stamps nothing (`live_root_query_collects_rooted`). | Reported to mark against the live root query. | reported | correctness |
| CACHE-9 | A narinfo ticket is admitted only if its NAR is stored on the placement and not being deleted (`served_narinfo_has_nar`). | Whether the code checks this was not established. | reported | correctness |
| CACHE-10 | Ticket begin is refused for a key with an unfinished deletion job or a delete request in flight. | Whether the code checks this was not established. | reported | correctness |
| CACHE-11 | Collection is top-down: a plan is refused if an active object outside the plan refers to a candidate, and an apply tombstones only a set closed in the same sense (`apply_leaves_no_dangling`). | Whether the code checks this was not established. | reported | correctness |
| CACHE-12 | A retention refresh holds a lease and is reaped on expiry (`Roots.crashed_refresh_can_be_reaped`). | No lease, owner, or expiry column (`SCHEMA:2122-2160`). | confirmed | lifetime |
| CACHE-15 | Publication computes the catalog from staged observations plus covered tickets; the scanner supplies no object list. | Reported scanner-supplied. | reported | correctness |
| CACHE-16 | A root on a tombstoned object is accepted, revives nothing, and makes every later mark unclean until the path is republished or the root removed (`tombstoned_root_blocks_apply`). This stalls collection for the whole cache. | Unspecified. | reported | design change |
| CACHE-17 | Reclaimed and leaked bytes are sums over job rows (`counted_at_most_once`). | Reported to be counters. | reported | design change |
| CACHE-20 | A narinfo ticket is admitted only if its NAR and the narinfo of every other store path it refers to are stored on the placement and not being deleted, and the ticket guards all of those keys. A dependency that is only ticketed does not count: bytes first (`begin_checks_references`, `served_closure_present`). | Whether the code checks this was not established. | reported | correctness |
| CACHE-21 | A lease renewal roots every cutoff the head lease roots, and an index advance on a retired subscription is refused (`Roots.renew_keeps_rooting`, `Roots.retired_index_refused`). | Not specified. | reported | design change |
| CACHE-28 | A plan lists its candidates referrers first and is refused otherwise; closure from above is checked at plan time only, and the apply computes its own closed set (`referrersFirst_iff`, `applicable_closed`, `byRank_referrersFirst`). | Whether the code checks this was not established. | reported | design change |

The cache constants in `Hub.Cache.Timing.standard` were read from the code
(confirmed): inventory lease 900 s and heartbeat 300 s, unreferenced grace 7
days, tombstone retention 30 days, plan lifetime 900 s, presign lifetime
300 s with a 60 s grace, ticket lifetime 360 s, and prune horizons of 14 and
30 days.
