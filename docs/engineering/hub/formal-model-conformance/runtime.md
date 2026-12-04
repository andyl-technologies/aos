# Conformance: runtime

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

"Confirmed by absence" below means no such code was found where it would have
to be.

### RUN-1 Multi-process modes run process-local exclusion

- **Requires.** In replicated, Worker-only, and hybrid deployments every
  exclusion mechanism in play is decided by durable state checked in the
  statement that commits the protected write. Startup refuses otherwise and
  reports the mechanisms.
- **Code today.** The publish lease is in memory by default
  (`crates/hub/aos-hub-native/src/server.rs:152`) and database-backed only
  for PostgreSQL (`crates/hub/aos-hub-native/src/main.rs:1557-1563`). No
  startup check compares the mode with the mechanisms. That the PostgreSQL
  lease gates admission only is reported; see
  [PUB-P1](publication.md#pub-p1-the-publish-lease-fences-no-publication-transition).
- **Status.** confirmed.
- **Consequence.** Two replicas both hold an in-memory lease. The model's
  `reported_*_offenders` theorems list what must change per mode: the publish
  lease everywhere, the ingress nonce in hybrid, queue execution in
  Worker-only.
- **Support.** `admissible_multi_fenced`, `exclusion_transfers`;
  counterexample `LocalLease.two_replicas_both_inside`.
- **Kind.** correctness.

### RUN-3 A captured ingress envelope is replayable for its lifetime

- **Requires.** For a non-safe method the origin records the envelope's
  request identifier in a durable table in the transaction that admits the
  request and refuses a second arrival. Rows are forgotten only after expiry
  plus the skew bound.
- **Code today.** The envelope is signed, verified, and bound to the request
  (`crates/hub/aos-hub-db/src/hybrid_ingress.rs:124-150`, `:622-626`;
  `crates/hub/aos-hub-native/src/server.rs:291`). There is no nonce store.
- **Status.** confirmed (the absence by absence).
- **Consequence.** A captured mutating envelope can be replayed for 30
  seconds.
- **Support.** `mutation_once`; counterexample
  `ingress_without_nonce_replays`.
- **Kind.** correctness.

### RUN-6 Results are not accepted against current fences

- **Requires.** Native accepts a Worker result only for the outstanding plan,
  with the echoed identity, with the plan's fences equal to the current ones
  (placement, binding, snapshot, authority term, job claim), unexpired on
  native's clock, and, for a list, at the exact next cursor.
- **Code today.** `validate_result`
  (`crates/hub/aos-hub-native/src/storage_work.rs:1446`) checks plan,
  placement, and binding identity and version against the plan it issued;
  the time check applies to three operations (`:1409-1444`); list pages only
  require the cursor not to repeat
  (`crates/hub/aos-hub-native/src/storage_work/fetch.rs:116-165`). Whether
  each caller re-reads the versions in the committing transaction was not
  traced.
- **Status.** confirmed for what `validate_result` checks.
- **Consequence.** A result computed against a superseded placement or
  binding can be committed as evidence.
- **Support.** `accepted_exact`; counterexample
  `unfenced_result_commits_stale`.
- **Kind.** correctness.

### RUN-7 Mutations are deduplicated by plan identifier

- **Requires.** One durable operation identifier per mutation, the same
  across reissued plans; the per-key guard keys its receipt by it.
- **Code today.** The external-object executor passes the plan identifier as
  the operation identifier
  (`crates/hub/aos-hub-worker/src/external_object/executor.rs:343`) and empty
  puts use a fresh UUID (`:672`).
- **Status.** confirmed.
- **Consequence.** A mutation reissued after a lost reply arrives under a new
  identifier and the guard treats it as new work.
- **Support.** `resend_is_replay`, `effect_once`.
- **Kind.** correctness.

### RUN-8 Queue executions create the row on delivery

- **Requires.** A job row exists before any message for it. A delivery claims
  an existing row in one statement. The effect and its follow-up rows are
  written in the transaction that completes the row under its claim number.
- **Code today.** The claim is three non-transactional statements that create
  the row on delivery (`crates/hub/aos-hub-db/src/db/worker_jobs.rs:58-111`);
  the lease is 900 seconds with no heartbeat; the token is checked only at
  complete and release (`:140-151`, `:172-183`); completed rows are pruned
  after 14 days
  (`crates/hub/aos-hub-db/src/db/retention_prune.rs:540-562`).
- **Status.** confirmed.
- **Consequence.** A slow consumer taken over at 900 seconds runs its effect
  a second time; a message redelivered after its row was pruned reruns
  finished work, and no fixed retention makes that safe for follow-up
  chains.
- **Support.** `applied_once`, `redelivery_after_done_refused`;
  counterexamples `completion_only_fence_runs_twice`, `early_prune_reruns`,
  `chain_outlives_retention`.
- **Kind.** correctness.

### RUN-9 Placement copies are unfenced and the last copy can be removed

- **Requires.** A placement is marked complete only by the scan that owns the
  claim, with evidence for every live object. A copy goes through the per-key
  guard. Evict and remove are refused while the placement holds the last
  verified copy. A drain is executed by a controller.
- **Code today.** Scan claim, heartbeat, finish, and evidence writes are
  fenced; the copy phase is not
  (`crates/hub/aos-hub-service/src/placement_scan.rs:248-452`, `:798-915`).
  `delete_surface_placement`
  (`crates/hub/aos-hub-db/src/db/queries/topology/placements_mutations_apply_snapshot_from_placement.rs:1249-1361`)
  has no check that other placements hold copies. Drain creates an operation
  that no controller executes.
- **Status.** confirmed (the drain by absence).
- **Consequence.** A late copy by a superseded scan can leave wrong bytes in
  a placement marked complete; deleting a placement can remove the only
  verified copy; a draining placement stays draining.
- **Support.** `last_copy_kept`, `remove_needs_other_copies`,
  `drained_can_be_removed`; counterexample `raw_copy_corrupts_complete`.
- **Kind.** correctness and lifetime.

### RUN-10 The edge cache key has no publication generation

- **Requires.** Cache entries are keyed by resource and the origin's
  publication generation. A visibility change commits only after every edge
  adopted the announced generation.
- **Code today.** The hybrid front key hashes deployment, asset version, URL,
  and three accept headers
  (`crates/hub/aos-hub-worker/src/hybrid_front/policy.rs:95-148`), admits
  only immutable public responses (`:154-215`), and caps freshness at 60
  seconds. The Worker-only browse cache is keyed by URL and deployment with a
  10 second lifetime (`crates/hub/aos-hub-worker/src/lib.rs:810-848`).
- **Status.** confirmed.
- **Consequence.** After a surface is made private, a cached response can be
  served for up to the cap. The hybrid front's exposure is bounded by 60
  seconds and by admitting only immutable responses; the browse cache has no
  such restriction.
- **Support.** `restricted_never_served`; counterexamples
  `generationless_key_serves_stale`, `commit_before_adopt_serves_stale`.
- **Kind.** correctness.

### Smaller runtime items

| Item | Requires | Code today | Status | Kind |
| --- | --- | --- | --- | --- |
| RUN-2 | A hybrid native pairs with its Worker before listening: protocol version, required capabilities, and console asset version (`serving_hybrid_paired`). | Console readiness is checked with a 30 second retry (`crates/hub/aos-hub-native/src/main.rs:1372-1376`). There is no capability or protocol negotiation at startup. | confirmed (by absence) | design change |
| RUN-4 | The egress gateway deletes a nonce row only when its expiry plus the skew bound has passed (`upstream_once`, `eager_gateway_sends_twice`). | Insert before the upstream call; inline delete at expiry on the accepting replica's clock (`crates/hub/aos-hub-db/src/db/egress_nonce.rs:26-66`). Same code as [IAM-10](iam.md#iam-10-nonces-are-forgotten-on-the-accepting-replicas-clock). | confirmed | correctness |
| RUN-5 | The executor validates a closed plan in a fixed order, and a reply over the cap is an error (`validate_sound`, `reply_bounded`). | Validation at `crates/hub/aos-hub-worker/src/hybrid.rs:1672-1834` conforms. The Worker does not remember plan identifiers, and the specification does not ask it to. | confirmed | conforming |

The 4 day queue redelivery bound in `QueueTiming.standard` is a reading of
the platform's message retention and must be checked against the deployed
queue configuration.
