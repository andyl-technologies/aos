# Conformance: runtime

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

"Confirmed by absence" below means no such code was found where it would have
to be. A path given without its crate directory is cited as the survey
recorded it.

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

### RUN-6 List-page cursor ordering and plan expiry are validated, while commit-time SQL fence re-reads remain unsurveyed

- **Requires.** Native accepts a Worker result only for the outstanding plan,
  with the echoed identity, with the plan's fences equal to the current ones
  (placement, binding, snapshot, authority term, job claim), unexpired on
  native's clock, and, for a list, at the exact next cursor with exactly the
  targets in order.
- **Code today.** `validate_result_acceptance_at`
  (`crates/hub/aos-hub-native/src/storage_work.rs:1444-1494`) enforces a
  finite plan-expiry horizon on Native's clock across every storage-work
  operation, `validate_result` (`:1496-1505`) checks plan, placement, and
  binding identity and version against the issued plan, and
  `crates/hub/aos-hub-native/src/storage_work/fetch.rs:65-135` now validates
  strict list-page cursor ordering (strictly increasing keys,
  `first_key > requested_cursor`, and non-empty strictly advancing
  `next_cursor > last_key` for key cursors). The remaining gap is that
  whether every committing SQL transaction re-reads current placement,
  binding, snapshot, authority term, and job-claim fences is not established.
- **Status.** confirmed for `validate_result_acceptance_at`,
  `validate_result`, and `fetch.rs`; reported for remaining SQL commit sites.
- **Consequence.** Expired storage-work replies and out-of-order or stalled
  list pages are refused, while a result computed against a superseded
  placement or binding can still commit if its committing SQL transaction
  omits fence re-checks.
- **Support.** `accepted_exact`, `stale_refused`, `committed_once`;
  counterexample `unfenced_result_commits_stale`; vectors
  `work-result/stale-after-placement-change-refused`,
  `work-result/stale-after-authority-change-refused`,
  `work-result/bad-cursor-refused`.
- **Kind.** correctness.

### RUN-8 Worker queue jobs enforce record-first claiming and fenced follow-ups, while external effects still run outside the completion transaction

- **Requires.** A job row exists before any message for it. A delivery claims
  an existing row in one statement and never creates one. The effect and its
  follow-up rows are written in the transaction that completes the row under
  its claim number.
- **Code today.** Queue producers now persist `worker_job_executions` rows
  before enqueueing Cloudflare Queue messages (`record_worker_job` /
  `record_worker_jobs` / `record_worker_jobs_under_claim` at
  `crates/hub/aos-hub-db/src/db/worker_jobs.rs:71`, `:114`, `:158`, wired
  through `crates/hub/aos-hub-worker/src/workerqueue.rs:28`, `:73`, `:92`
  and `crates/hub/aos-hub-worker/src/entry/jobs.rs:303`), `claim_worker_job`
  (`worker_jobs.rs:244-295`) claims an existing row in a single `UPDATE`
  statement refusing unrecorded deliveries (`WorkerJobClaim::Unrecorded`,
  `:53`) and enforcing `MAX_WORKER_JOB_CLAIMS = 18` (`:22`, `:56`),
  `WorkerJobEffectFence::assert_live` (`entry/jobs.rs:435`) verifies and
  renews the incarnation-bound claim before effects, and
  `complete_worker_job_with_follow_ups` (`worker_jobs.rs:505`) writes
  follow-up job rows atomically inside the fenced completion transaction.
  The remaining gaps are that external side effects (provider/HTTP calls)
  still execute between `assert_live` and `complete_worker_job` rather than
  inside the committing SQL transaction, and completed rows prune on a fixed
  14-day horizon (`crates/hub/aos-hub-db/src/db/retention_prune.rs:540-562`).
- **Status.** confirmed.
- **Consequence.** Unrecorded queue deliveries can no longer be executed and
  follow-up jobs commit atomically with claim-fenced completion, while a
  stall during an already-dispatched external call or redelivery after
  14-day pruning remains outside `complete_worker_job`.
- **Support.** `applied_once`, `serial_execution`,
  `redelivery_after_done_refused`, `delivery_without_record_refused`,
  `takeover_fences_completion`; counterexamples
  `completion_only_fence_runs_twice`, `early_prune_reruns`,
  `chain_outlives_retention`; vectors
  `queue-job/delivery-without-record-refused`,
  `queue-job/redelivery-after-finish-refused`,
  `queue-job/takeover-fences-late-finish`.
- **Kind.** correctness.

### RUN-10 Edge cache keys now carry trusted server-side revisions, while multi-edge adoption gating remains open

- **Requires.** Cache entries are keyed by resource and the origin's
  publication generation. A visibility change commits only after every edge
  adopted the announced generation. While the origin is down only entries
  marked origin-independent are served.
- **Code today.** The hybrid front (`crates/hub/aos-hub-worker/src/hybrid_front/policy.rs`,
  `runtime.rs`) now strips client-supplied publication/visibility revision
  headers, unifies read and write cache keys using trusted server-side KV
  revisions, native browse responses emit trusted revision headers
  (`crates/hub/aos-hub-service/src/connect/browse_routes.rs`), and
  Worker-only mutations await KV browse revision bumps with active-revision
  cache purges before returning 2xx responses
  (`crates/hub/aos-hub-worker/src/entry/mod.rs`). The remaining gap is that
  visibility-narrowing commits do not yet wait for explicit multi-edge
  generation adoption (`commit_before_adopt_serves_stale`), and origin-outage
  origin-independent serving is not distinguished.
- **Status.** confirmed.
- **Consequence.** Untrusted revision header injection, unreachable
  read/write cache keys, and unversioned browse-cache purges are closed;
  coordinated multi-edge generation adoption before commit remains open.
- **Support.** `restricted_never_served`, `hit_is_current`,
  `never_stores_private`, `outage_serves_only_independent`; counterexamples
  `generationless_key_serves_stale`, `commit_before_adopt_serves_stale`;
  vectors `edge-cache/made-private-not-served`,
  `edge-cache/change-waits-for-every-edge`.
- **Kind.** correctness.

### RUN-11 Message retention is now configured in wrangler.toml, while queue creation and DLQ consumption remain bare

- **Requires.** The deployment sets the queue's message retention
  explicitly, so that the redelivery bound plus the skew is at most the
  retention of completed execution records and the inequality is a property
  of the deployment. With record-first executions
  ([RUN-8](#run-8-worker-queue-jobs-enforce-record-first-claiming-and-fenced-follow-ups-while-external-effects-still-run-outside-the-completion-transaction))
  safety does not depend on the bound; it keeps a pruned row from having a
  message left.
- **Code today.** Both checked-in `crates/hub/aos-hub-worker/wrangler.toml`
  and generated `render_wrangler_toml`
  (`crates/hub/aos-hub-native/src/cloudflare.rs:1019`, `:1036`) now set
  `message_retention_period = 345600` (4 days, well below the 14-day
  completed-row prune horizon). The remaining gap is that
  `queue_create_args` (`cloudflare.rs:1118-1120`) still runs a bare create
  without retention flags, and no consumer of the dead-letter queue exists.
- **Status.** confirmed.
- **Consequence.** Generated and checked-in wrangler configs now bind the
  4-day queue retention explicitly; CLI queue creation flags and DLQ
  consumption remain open.
- **Support.** `QueueTiming.standard_valid`, `pruned_after_last_delivery`;
  counterexample `early_prune_reruns`; vector
  `queue-job/prune-only-after-retention`.
- **Kind.** design change.

### RUN-12 Native and Worker startups validate shared mechanism manifests, while mechanical build-time guard verification remains open

- **Requires.** Each coordination mechanism declares whether its state is
  durable, the guards of the transaction that performs its protected write
  with what backs each, and whether that write carries the token. A
  mechanism counts as fenced only with all of: durable, at least one guard,
  no guard backed by observation alone, token carried. Startup evaluates the
  admissibility rule on the classification derived from the declaration.
- **Code today.** Shared startup coordination-mechanism manifest evaluation
  now lives in `crates/hub/aos-hub-db/src/coordination_manifest.rs:24-120`
  (`DeploymentTopologyMode`, `CoordinationMechanismDeclaration`,
  `MechanismGuardEvidence`, `validate_startup_mechanism_manifest`) and is
  wired fail-closed into both Native startup
  (`crates/hub/aos-hub-native/src/serve_cmd.rs:1633`, covering
  `publish_lease`, `controller_leases`, `placement_scan_claims`,
  `worker_job_executions`, `request_rate_limiter`, and
  `hybrid_ingress_replay`) and Worker-only / Hybrid startup
  (`crates/hub/aos-hub-worker/src/runtime_gate.rs:124-305`, enforced in
  `crates/hub/aos-hub-worker/src/entry/router.rs:414`). The remaining gap is
  that manifest declarations are still hand-authored rather than mechanically
  verified against SQL commit statements at build time (see also
  [RUN-8](#run-8-worker-queue-jobs-enforce-record-first-claiming-and-fenced-follow-ups-while-external-effects-still-run-outside-the-completion-transaction)).
- **Status.** confirmed.
- **Consequence.** Both Native and Worker startups now fail closed from
  shared derived mechanism evidence, while automated build-time verification
  of declared guards against SQL statements remains open.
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

### RUN-15 No targeted purge is sent

- **Requires.** On a publication commit and on a route change the origin
  sends a targeted purge for the resource, from an outbox row written in the
  committing transaction, and edges apply purges as they arrive. A content
  update that changes no visibility relies on purge plus lifetime. A change
  that restricts visibility goes through the generation
  ([RUN-10](#run-10-edge-cache-keys-now-carry-trusted-server-side-revisions-while-multi-edge-adoption-gating-remains-open)),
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
- **Code today.** Effects verify and renew claims via
  `WorkerJobEffectFence::assert_live` before dispatch, but still execute
  outside `complete_worker_job`, as in
  [RUN-8](#run-8-worker-queue-jobs-enforce-record-first-claiming-and-fenced-follow-ups-while-external-effects-still-run-outside-the-completion-transaction).
- **Status.** confirmed for `WorkerJobEffectFence`; reported across two
  binary versions.
- **Consequence.** During a rolling deploy an item whose external side effect
  stalls after `assert_live` and is taken over by another binary version can
  still receive both versions' effects.
- **Support.** `one_version_per_item`, `mixed_versions_serial`,
  `claim_decides_version`, `interrupted_item_recoverable`; counterexample
  `Eager.eager_body_applies_both_versions`; vectors
  `loop-rollout/takeover-across-versions-old-refused`,
  `loop-rollout/eager-body-applies-both-versions`.
- **Kind.** correctness.

## Conforming

- **Manifest-driven coordination mechanism admissibility at Native startup
  (formerly `RUN-1`, confirmed).** `build_startup_mechanism_manifest` and
  `validate_startup_mechanism_manifest`
  (`crates/hub/aos-hub-native/src/serve_cmd.rs:330`, `:336`, `:1606-1607`,
  `:1642-1842`) evaluate durability, non-observation guards, and commit-time
  token carriage across `publish_lease`, `controller_leases`,
  `placement_scan_claims`, `worker_job_executions`, `request_rate_limiter`,
  and `hybrid_ingress_replay` at Native startup, refusing unfenced exclusion
  mechanisms in replicated and hybrid topologies (`admissible_multi_fenced`,
  `exclusion_transfers`).
- **Drain-first placement deletion and fenced scan/drain object copy commits
  (formerly `RUN-9` and `RUN-17`, confirmed).** `delete_surface_placement`
  (`crates/hub/aos-hub-db/src/db/queries/topology/placements_mutations_apply_snapshot_from_placement.rs:1547`,
  `:2096`) and control-plane plans/applies
  (`crates/hub/aos-hub-service/src/service/operations/topology/placements_plans.rs:723`,
  `placements_mutations.rs:962`) forbid direct deletion of `'active'`
  placements (requiring a `'draining'` transition first), enforce
  `SOLE_LIVE_COPY_DRAIN_GUARD` with `MAX_COPY_VERIFICATION_AGE_SECS` sibling
  freshness under the surface row lock, and protect pinned `'retired'`
  publications; `PlacementDrainController` and `placement_scan.rs:413-445`,
  `:1294-1460` fence every scan/drain physical copy against claim
  takeover/expiry, post-restore incarnation bumps, concurrent source/destination
  placement state/version changes, and catalog digest mismatches
  (`live_object_has_verified_copy`, `delete_only_after_drain`,
  `drained_can_be_removed`).
- **Deployment incarnation binding in scan claims, worker job claims, and
  hybrid ingress envelopes (formerly `RUN-14`, confirmed).**
  `format_incarnation_claim_token`, `parse_incarnation_claim_token`, and
  `claim_token_incarnation`
  (`crates/hub/aos-hub-db/src/db/restore_fencing.rs:75-121`) bind
  `placement_scan_claims`
  (`placements_mutations_create_placement_equivalence.rs:313`,
  `placement_scan.rs:413`) and `worker_job_executions` (`worker_jobs.rs:62`,
  `:93-97`, `:166`, `:212`) to durable `deployment_incarnation`;
  `HybridIngressAssertion` (`hybrid_ingress.rs:147`, `:555`, `:809-830`,
  `server.rs:398`, `egress_nonce.rs:122`, `hub-worker/src/hybrid.rs`) carries
  and enforces `deployment_incarnation`; and post-restore quarantine refuses
  mutating scan, job, and ingress operations until `reconcile_post_restore`
  (`tokens_never_repeat`, `restore_fences_earlier_claims`,
  `earlier_envelope_refused`).

- **Deterministic business operation IDs on Native storage-work mutation
  plans (formerly `RUN-7`, confirmed).**
  `StorageWorkOperation::deterministic_operation_id`
  (`crates/hub/aos-hub-db/src/storage_work.rs:438-460`, wired into Native
  plan construction in `crates/hub/aos-hub-native/src/storage_work.rs`)
  populates stable cross-retry `operation_id`s on mutating plans, consumed by
  Worker per-key guard receipts via `effective_operation_id()`
  (`storage_work.rs:1146`, `resend_is_replay`, `effect_once`).

- **Durable hybrid ingress replay protection and multi-key rotation (formerly
  `RUN-3`, confirmed).** All mutating hybrid ingress requests record
  single-use nonces in `egress_request_nonces` with 30-second skew grace
  (`crates/hub/aos-hub-native/src/server.rs:398-430`,
  `crates/hub/aos-hub-db/src/db/egress_nonce.rs`), and `HybridIngressKey`
  supports primary plus `previous_keys`
  (`crates/hub/aos-hub-db/src/hybrid_ingress.rs:542-730`) wired into native
  and Worker ingress configuration for zero-downtime secret rotation
  (`mutation_once`, `replayed_mutation_refused`, `safe_replay_tolerated`).
- **Egress nonce skew margin and bounded lifetime (formerly `RUN-4`,
  confirmed).** `admit_egress_request`
  (`crates/hub/aos-hub-db/src/db/egress_nonce.rs:20-92`) rejects nonces
  beyond `EGRESS_NONCE_MAX_LIFETIME_SECS = 90` and retains rows for
  `EGRESS_NONCE_SKEW_GRACE_SECS = 30` past `expires_at` before pruning
  (`prune_keeps_within_margin`, `specified_run_refuses_second`). Same code as
  `IAM-10` in [iam.md](iam.md#conforming-or-deliberately-kept).
