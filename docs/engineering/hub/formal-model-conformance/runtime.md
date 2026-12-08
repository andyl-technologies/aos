# Conformance: runtime

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

"Confirmed by absence" below means no such code was found where it would have
to be. A path given without its crate directory is cited as the survey
recorded it.

### RUN-1 Multi-process modes run process-local exclusion

- **Requires.** In replicated, Worker-only, and hybrid deployments every
  exclusion mechanism in play is decided by durable state checked in the
  statement that commits the protected write. Optimizations may be
  process-local. Startup refuses otherwise and reports the mechanisms.
- **Code today.** The publish lease is in memory by default
  (`crates/hub/aos-hub-native/src/server.rs:152`) and database-backed only
  for PostgreSQL URLs (`crates/hub/aos-hub-native/src/main.rs:1557-1563`).
  The PostgreSQL lease gates admission only: `DatabasePublishLease` has
  acquire and release and nothing else
  (`crates/hub/aos-hub-service/src/lease.rs:215-251`), acquire is three
  statements with no transaction
  (`crates/hub/aos-hub-db/src/db/publish_lease.rs:38-63`), the table has no
  generation column (`schema.sql:1056-1060`), and no statement that commits a
  publication reads `publish_leases`; see
  [PUB-P1](publication.md#pub-p1-the-publish-lease-fences-no-publication-transition).
  Also process-local: the rate limiter (`ratelimit.rs:256-257`), the local
  delete lock (`local_fs_delete.rs:21-27`), the snapshot mutex
  (`image_snapshot.rs:26`, disabled in hybrid at `main.rs:1431-1433`), the
  pack admission controller
  (`crates/hub/aos-hub-service/src/service/pack_admission.rs`, wired at
  `crates/hub/aos-hub-service/src/service.rs:1258-1262`, `:1649`),
  the reaper cursor (`direct_upload_reaper.rs:167`), and the inventory
  continuation (`main.rs:2976`). Hybrid requires PostgreSQL
  (`main.rs:1252-1257`). No startup check compares the mode with the
  mechanisms.
- **Status.** confirmed.
- **Consequence.** Two replicas both hold an in-memory lease, and on
  PostgreSQL a publication whose lease was taken over still commits. The
  `reported_*_offenders` theorems list what must change per mode: the publish
  lease everywhere, the ingress nonce in hybrid, queue execution in
  Worker-only.
- **Support.** `admissible_multi_fenced`, `exclusion_transfers`,
  `reported_replicated_postgres_offenders`, `reported_hybrid_offenders`,
  `reported_worker_only_offenders`; counterexample
  `LocalLease.two_replicas_both_inside`; vectors
  `deployment/reported-replicated-refused`,
  `deployment/reported-hybrid-refused`,
  `deployment/process-local-rate-limiter-tolerated`.
- **Kind.** correctness.

### RUN-2 Hybrid startup does not negotiate with the Worker

- **Requires.** A hybrid native pairs with its Worker before it listens: the
  storage-work protocol version, every capability its configured features
  need, and the console asset bundle its pages reference all match. A
  refusal is terminal for that start.
- **Code today.** Console readiness is checked with a 30 second retry and
  fails closed (`crates/hub/aos-hub-native/src/main.rs:1372-1376`,
  `serve_helpers.rs:17-73`). There is no capability or protocol negotiation
  with the Worker at startup and no re-check afterwards.
- **Status.** confirmed (the absence by absence).
- **Consequence.** A native process serves against a Worker that lacks a
  capability or speaks another protocol version, and finds out per request.
- **Support.** `serving_hybrid_paired`, `pair_ready_iff`,
  `pair_is_negotiation`; vectors `deployment/hybrid-peer-missing-capability`,
  `deployment/hybrid-peer-old-protocol`,
  `deployment/hybrid-console-asset-mismatch`,
  `deployment/hybrid-peer-unreachable`.
- **Kind.** design change.

### RUN-3 A captured ingress envelope is replayable for its lifetime

- **Requires.** The origin accepts only an envelope from a trusted key, for
  this deployment, binding method, path, and body, inside a 30 second
  lifetime with 5 seconds of future tolerance. For a non-safe method the
  origin records the envelope's request identifier in a durable table in the
  transaction that admits the request and refuses a second arrival. Rows are
  forgotten only after expiry plus the skew bound.
- **Code today.** The envelope is signed, verified, and bound to the request
  (`crates/hub/aos-hub-db/src/hybrid_ingress.rs:124-150`, constants
  `:116-117`, window rule `:622-626`; signed at
  `crates/hub/aos-hub-worker/src/hybrid.rs:1936-1950`; verified at
  `crates/hub/aos-hub-native/src/server.rs:291`; authority, client, and
  scheme taken from the envelope at `server.rs:409-433`; transport headers
  stripped at `hybrid.rs:1954-1958`, `2293-2308`). There is no nonce store.
- **Status.** confirmed (the absence by absence).
- **Consequence.** A captured mutating envelope can be replayed for 30
  seconds. Safe methods are exempt by design.
- **Support.** `mutation_once`, `replayed_mutation_refused`,
  `safe_replay_tolerated`; counterexample `ingress_without_nonce_replays`;
  vectors `ingress/replayed-mutation-refused`,
  `ingress/two-replicas-one-accepts`, `ingress/safe-read-replay-tolerated`.
- **Kind.** correctness.

### RUN-6 Results are not accepted against current fences

- **Requires.** Native accepts a Worker result only for the outstanding plan,
  with the echoed identity, with the plan's fences equal to the current ones
  (placement, binding, snapshot, authority term, job claim), unexpired on
  native's clock, and, for a list, at the exact next cursor with exactly the
  targets in order.
- **Code today.** `validate_result_acceptance_at`
  (`crates/hub/aos-hub-native/src/storage_work.rs:1444-1494`) now enforces a
  finite plan-expiry horizon on Native's clock across every storage-work
  operation (`now < plan.expires_at`, or `plan.issued_at + 600` for
  long-running operations), and `validate_result` (`:1496-1505`) checks
  plan, placement, and binding identity and version against the issued plan.
  The remaining gap is that list pages still only require cursors not to
  repeat (`crates/hub/aos-hub-native/src/storage_work/fetch.rs:116-165`),
  and whether every committing transaction re-reads current placement,
  binding, snapshot, authority term, and job-claim fences is not established.
- **Status.** confirmed for `validate_result_acceptance_at` and
  `validate_result`.
- **Consequence.** Expired storage-work replies are now refused across all
  operations, but a result computed against a superseded placement or binding
  can still be committed if the committing transaction does not re-check the
  current fence rows.
- **Support.** `accepted_exact`, `stale_refused`, `committed_once`;
  counterexample `unfenced_result_commits_stale`; vectors
  `work-result/stale-after-placement-change-refused`,
  `work-result/stale-after-authority-change-refused`,
  `work-result/bad-cursor-refused`.
- **Kind.** correctness.

### RUN-7 Mutations are deduplicated by plan identifier

- **Requires.** One durable operation identifier per mutation, the same
  across reissued plans; the per-key guard keys its receipt by it; native
  sends a mutating plan once and then asks under the same identifier.
- **Code today.** `StorageWorkPlan` now carries an optional `operation_id`
  with `effective_operation_id()` fallback to `plan_id`
  (`crates/hub/aos-hub-db/src/storage_work.rs:512`, `:971-973`), and the
  Worker external-object paths pass `plan.effective_operation_id()`
  (`crates/hub/aos-hub-worker/src/external_object/executor.rs:343`,
  `crates/hub/aos-hub-worker/src/external_object/prepared_control.rs:82`) to
  the guard receipts keyed `mutation-receipt:{operation_id}`. The remaining
  gap is that Native plan builders still emit `operation_id: None` (falling
  back to per-attempt `plan_id`) and empty puts use a fresh UUID (`:672`), so
  reissued plans do not yet carry one stable durable operation identifier
  end-to-end. Mutations get one attempt (`storage_work.rs:960-965`).
- **Status.** confirmed.
- **Consequence.** Once a caller supplies `operation_id`, the Worker guard
  deduplicates across reissued plans; while Native builders leave
  `operation_id` unset, a reissued mutation still falls back to a new
  `plan_id` and is treated as new work.
- **Support.** `resend_is_replay`, `effect_once`, `commit_once`,
  `mutation_never_resent`.
- **Kind.** correctness.

### RUN-8 Queue executions create the row on delivery

- **Requires.** A job row exists before any message for it. A delivery claims
  an existing row in one statement and never creates one. The effect and its
  follow-up rows are written in the transaction that completes the row under
  its claim number.
- **Code today.** The claim is three non-transactional statements that create
  the row on delivery (`crates/hub/aos-hub-db/src/db/worker_jobs.rs:58-68`,
  `:70-79`, `:99-111`); the lease is 900 seconds with no heartbeat; the token
  is checked only at complete and release (`:140-151`, `:172-183`), so
  effects are unfenced; the continuation identity is a hash of parent
  operation, sequence, cursor, and job
  (`crates/hub/aos-hub-service/src/jobs.rs:190-217`); completed rows are
  pruned after 14 days
  (`crates/hub/aos-hub-db/src/db/retention_prune.rs:540-562`).
- **Status.** confirmed.
- **Consequence.** A slow consumer taken over at 900 seconds runs its effect
  a second time; a message redelivered after its row was pruned reruns
  finished work, and no fixed retention makes that safe for follow-up
  chains.
- **Support.** `applied_once`, `serial_execution`,
  `redelivery_after_done_refused`, `delivery_without_record_refused`,
  `takeover_fences_completion`; counterexamples
  `completion_only_fence_runs_twice`, `early_prune_reruns`,
  `chain_outlives_retention`; vectors
  `queue-job/delivery-without-record-refused`,
  `queue-job/redelivery-after-finish-refused`,
  `queue-job/takeover-fences-late-finish`.
- **Kind.** correctness.

### RUN-9 Placement copies are unfenced and the last copy can be removed

- **Requires.** A placement is marked complete only by the scan that owns the
  claim, with evidence for every live object. A copy goes through the per-key
  guard and can only write catalogued bytes. Evict and remove are refused
  while the placement holds the last verified copy. A drain is executed by a
  controller.
- **Code today.** Scan claim, heartbeat, finish, and evidence writes are
  fenced by token, version, and lease; the copy phase is not
  (`crates/hub/aos-hub-service/src/placement_scan.rs:248-452`, `:798-915`),
  and external bindings re-read the claim and then act
  (`db/external_copy.rs:55-100`). Readiness requires presence rows with
  matching hash and size
  (`crates/hub/aos-hub-db/src/db/queries/topology/placements_mutations_apply_snapshot_from_placement.rs:705-737`).
  `delete_surface_placement` (`:1249-1361` of the same file) has no check
  that other placements hold copies. Drain sets the desired state and creates
  an operation that no controller executes.
- **Status.** confirmed (the drain by absence).
- **Consequence.** A late copy by a superseded scan can leave wrong bytes in
  a placement marked complete; deleting a placement can remove the only
  verified copy; a draining placement stays draining.
- **Support.** `complete_serves_live`, `last_copy_kept`,
  `remove_needs_other_copies`, `copy_keeps_content`,
  `drained_can_be_removed`; counterexample `raw_copy_corrupts_complete`;
  vectors `placement-scan/drain-keeps-last-copy`,
  `placement-scan/copy-writes-only-catalogued-bytes`,
  `placement-scan/takeover-refuses-late-evidence`.
- **Kind.** correctness and lifetime.

### RUN-10 The edge cache key has no publication generation

- **Requires.** Cache entries are keyed by resource and the origin's
  publication generation. A visibility change commits only after every edge
  adopted the announced generation. While the origin is down only entries
  marked origin-independent are served.
- **Code today.** The hybrid front key hashes deployment, asset version, URL,
  and three accept headers
  (`crates/hub/aos-hub-worker/src/hybrid_front/policy.rs:95-148`), admits
  only responses with status 200, at most 256 KiB, no `set-cookie`, and
  `public`, `immutable`, and a positive max-age (`:154-215`), and caps
  freshness at 60 seconds. Requests with authorization, a cookie, a query,
  or a range bypass it, and nothing stale is served on origin failure. The
  Worker-only browse cache is keyed by URL and deployment with a 10 second
  lifetime (`crates/hub/aos-hub-worker/src/lib.rs:810-848`, `:1654-1657`).
- **Status.** confirmed.
- **Consequence.** After a surface is made private, a cached response can be
  served for up to the cap. The hybrid front's exposure is bounded by 60
  seconds and by admitting only immutable responses; the browse cache has no
  such restriction. The specification also differs in two smaller ways: it
  allows `public, max-age` pages, which the hybrid front does not admit, and
  it bypasses on a session cookie where the code bypasses on any cookie.
- **Support.** `restricted_never_served`, `hit_is_current`,
  `never_stores_private`, `outage_serves_only_independent`; counterexamples
  `generationless_key_serves_stale`, `commit_before_adopt_serves_stale`;
  vectors `edge-cache/made-private-not-served`,
  `edge-cache/change-waits-for-every-edge`.
- **Kind.** correctness.

### RUN-11 The queue's message retention is a platform default

- **Requires.** The deployment sets the queue's message retention
  explicitly, so that the redelivery bound plus the skew is at most the
  retention of completed execution records and the inequality is a property
  of the deployment. With record-first executions
  ([RUN-8](#run-8-queue-executions-create-the-row-on-delivery)) safety does
  not depend on the bound; it keeps a pruned row from having a message left.
- **Code today.** `crates/hub/aos-hub-worker/wrangler.toml:134-145` sets
  `max_batch_size = 10`, `max_batch_timeout = 5`, `max_concurrency = 4`,
  `max_retries = 5`, and a dead-letter queue. The generator writes the same
  (`crates/hub/aos-hub-native/src/cloudflare.rs:1003-1013`, constant at
  `:105`) and creates queues with a bare create (`:1118-1120`). No message
  retention, retry delay, or delivery delay is configured, and messages are
  retried and acknowledged plainly
  (`crates/hub/aos-hub-worker/src/lib.rs:1772,1782,1788`). Completed rows are
  pruned after 14 days (`retention_prune.rs:24`). No consumer of the
  dead-letter queue was found.
- **Status.** confirmed (the missing settings and the missing consumer by
  absence).
- **Consequence.** The 4 days in `QueueTiming.standard` is the platform's
  default, which an operator can raise to 14 days, equal to the prune
  retention. With rows created on delivery, as the code does today, a
  message that outlives its row reruns finished work.
- **Support.** `QueueTiming.standard_valid`, `pruned_after_last_delivery`;
  counterexample `early_prune_reruns`; vector
  `queue-job/prune-only-after-retention`.
- **Kind.** design change.

### RUN-12 No build declares the evidence for its mechanisms

- **Requires.** Each coordination mechanism declares whether its state is
  durable, the guards of the transaction that performs its protected write
  with what backs each, and whether that write carries the token. A
  mechanism counts as fenced only with all of: durable, at least one guard,
  no guard backed by observation alone, token carried. Startup evaluates the
  admissibility rule on the classification derived from the declaration.
- **Code today.** No such declaration exists. The specification carries the
  survey of the code as data (`Manifest.surveyed`): the publish lease is
  durable on PostgreSQL but its token is not carried by the commit; the
  queue execution claim is durable but its effects carry no token; no store
  remembers ingress envelopes.
- **Status.** reported. The three facts in the surveyed manifest are those of
  [RUN-1](#run-1-multi-process-modes-run-process-local-exclusion),
  [RUN-8](#run-8-queue-executions-create-the-row-on-delivery), and
  [RUN-3](#run-3-a-captured-ingress-envelope-is-replayable-for-its-lifetime).
- **Consequence.** A mechanism's strength is a label somebody assigns. A
  lease that is only read when work starts can be called fenced, and a
  change that drops the token from a protected write passes review.
- **Support.** `classify_fenced_iff`, `derived_surveyed`,
  `surveyed_offenders`, `derived_start_refuses`, `dropping_token_refused`;
  vectors `mechanism-evidence/surveyed-replicated-publish-lease-observed`,
  `mechanism-evidence/token-missing-from-write-refused`,
  `mechanism-evidence/observed-guard-refused`,
  `mechanism-evidence/no-declared-guard-refused`.
- **Kind.** design change.

### RUN-13 Storage work plans are not negotiated per plan

- **Requires.** Native issues a plan only at a protocol version both sides
  advertise and only if the Worker advertised the capabilities that
  operation needs: `storageWork` for all, `metadataBatch` for batch metadata
  inspection, `gcIncarnation` for conditional delete. The executor runs a
  plan only under the plan's own version and refuses a version it does not
  implement. A pairing that has gone stale issues nothing until re-paired.
- **Code today.** Readiness checks the console bundle only
  ([RUN-2](#run-2-hybrid-startup-does-not-negotiate-with-the-worker)). There
  is no advertisement and no per-plan check.
- **Status.** reported; it rests on the absence confirmed for RUN-2.
- **Consequence.** During a rolling deploy native can issue a plan at a
  version, or for an operation, that the Worker serving it does not
  implement.
- **Support.** `issue_in_intersection`, `issue_needs_capability`,
  `executes_own_version`, `rollout_never_misread`,
  `redeployed_executor_refuses`, `stale_pairing_issues_nothing`; vectors
  `work-negotiate/highest-common-version-issued`,
  `work-negotiate/missing-versioned-delete-withdraws-delete-only`,
  `work-negotiate/rollout-plan-executed-under-own-version`,
  `work-plan/unsupported-version-refused`.
- **Kind.** design change.

### RUN-14 The scan claim token and the ingress envelope name no incarnation

- **Requires.** A placement scan's claim token is the pair of the deployment
  incarnation and the claim number, and a fenced evidence write compares
  both. The ingress envelope carries the incarnation and the origin refuses
  any other. A restored database serves nothing in this area until it is
  reconciled.
- **Code today.** The claim token is a counter in the row, and the envelope
  names the deployment but no incarnation.
- **Status.** reported.
- **Consequence.** After a database restore the counter is granted again,
  and a scan that held a claim before the restore writes evidence under it.
  The restored nonce table (once
  [RUN-3](#run-3-a-captured-ingress-envelope-is-replayable-for-its-lifetime)
  is fixed) has forgotten an envelope that is still inside its window, and
  the mutation is accepted a second time.
- **Support.** `tokens_never_repeat`, `restore_fences_earlier_claims`,
  `earlier_envelope_refused`, `reconciling_admits_nothing`; counterexamples
  `counter_only_token_admits_old_holder`, `unbound_envelope_replays`;
  vectors `runtime-restore/prerestore-claim-fenced`,
  `runtime-restore/prerestore-envelope-refused`,
  `runtime-restore/counter-only-token-admits-old-holder`,
  `runtime-restore/unbound-envelope-replays`.
- **Kind.** correctness.

### RUN-15 No targeted purge is sent

- **Requires.** On a publication commit and on a route change the origin
  sends a targeted purge for the resource, from an outbox row written in the
  committing transaction, and edges apply purges as they arrive. A content
  update that changes no visibility relies on purge plus lifetime. A change
  that restricts visibility goes through the generation
  ([RUN-10](#run-10-the-edge-cache-key-has-no-publication-generation)),
  never through purge alone.
- **Code today.** No purge is sent; freshness is the 60 second and 10 second
  caps.
- **Status.** reported.
- **Consequence.** Updated public content stays stale at the edge until its
  entry expires. Nothing private is exposed by this item alone: a purge
  carries freshness, not privacy.
- **Support.** `stale_hit_bounded`, `delivered_purge_misses`,
  `hit_was_public`; counterexample
  `PurgeOnly.purge_only_hide_serves_private`; vectors
  `edge-purge/purge-lost-stale-until-cap`,
  `edge-purge/update-then-purge-delivered-misses`,
  `edge-purge/hide-by-purge-alone-serves-private`.
- **Kind.** design change.

### RUN-16 A rolling deploy can apply two versions' effects to one item

- **Requires.** The effect committed for a loop item is the body of the
  version that owns the claim at completion, written in the completing
  transaction. A loop writes no progress outside that transaction. Where two
  versions' bodies cannot both be right for an item, the newer behavior is
  gated on schema admission, not on which binary holds the claim.
- **Code today.** Effects are written outside the fenced completion, as in
  [RUN-8](#run-8-queue-executions-create-the-row-on-delivery).
- **Status.** reported; it rests on the code confirmed for RUN-8, and no
  loop was examined across two binary versions.
- **Consequence.** During a rolling deploy an item taken over by a worker of
  the other version can receive both versions' effects.
- **Support.** `one_version_per_item`, `mixed_versions_serial`,
  `claim_decides_version`, `interrupted_item_recoverable`; counterexample
  `Eager.eager_body_applies_both_versions`; vectors
  `loop-rollout/takeover-across-versions-old-refused`,
  `loop-rollout/eager-body-applies-both-versions`.
- **Kind.** correctness.

### RUN-17 Nothing requires fresh evidence before a placement leaves service

- **Requires.** The policy names the placements wanted, and a controller
  operation (a job row whose claim number is compared on every step)
  executes a drain. Starting a drain needs the policy to have dropped the
  placement and every live object to have a presence row, verified within
  the durability window, on another placement in service. A placement is
  deleted only after it is draining; there is no direct delete. A live
  object is evicted only from a draining placement. A presence row is
  refuted only when the bytes are absent. A publication needs a fresh
  verified copy in service. Repair copies through the per-key guard and then
  verifies. A surface's only placement cannot be drained.
- **Code today.** As
  [RUN-9](#run-9-placement-copies-are-unfenced-and-the-last-copy-can-be-removed):
  no controller executes a drain, `delete_surface_placement` deletes an
  in-service placement with no check of other copies, and the copy phase is
  unfenced. No guard on drain exists, so none evaluates the age of a
  presence row.
- **Status.** confirmed for the code cited in RUN-9 (the missing controller
  by absence). The freshness rule is a requirement on a guard the code does
  not have.
- **Consequence.** Today a placement holding the last copy can be deleted
  directly. A drain guard written as "every live object has a presence row
  on another active placement" would still lose data: a provider can lose an
  object after its row was written, and the drain that row justifies removes
  the copy that exists.
- **Support.** `live_object_has_verified_copy`, `drain_needs_fresh_copies`,
  `delete_only_after_drain`, `serving_copy_not_evicted`, `repair_finishes`,
  `drain_finishes`; counterexample
  `StaleRow.stale_row_drain_loses_last_copy`; vectors
  `placement-drain/stale-row-drain-loses-last-copy`,
  `placement-drain/stale-row-drain-refused`,
  `placement-drain/delete-in-service-placement-refused`,
  `placement-drain/only-placement-cannot-drain`.
- **Kind.** correctness.

## Conforming

- **Egress nonce skew margin and bounded lifetime (formerly `RUN-4`,
  confirmed).** `admit_egress_request`
  (`crates/hub/aos-hub-db/src/db/egress_nonce.rs:20-92`) rejects nonces
  beyond `EGRESS_NONCE_MAX_LIFETIME_SECS = 90` and retains rows for
  `EGRESS_NONCE_SKEW_GRACE_SECS = 30` past `expires_at` before pruning
  (`prune_keeps_within_margin`, `specified_run_refuses_second`). Same code as
  `IAM-10` in [iam.md](iam.md#conforming-or-deliberately-kept).
