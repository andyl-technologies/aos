# Conformance: clocks, leases, epochs, and jobs

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

## Leases

### CO-1 Worker queue job external effects still run outside the fenced completion transaction

- **Requires.** Every lease write is fenced by token in the transaction of
  the write it protects.
- **Code today.** The controller lease
  (`crates/hub/aos-hub-db/src/db/controller_leases.rs:79-107`, confirmed),
  registry index install (formerly `PUB-I1`, now conforming in
  [publication.md](publication.md#already-conforming)), `publish_leases`
  (formerly `PUB-P1`, now conforming in
  [publication.md](publication.md#already-conforming)), and Worker queue job
  record-first persistence, single-statement claiming, and follow-up job
  recording (`complete_worker_job_with_follow_ups` at
  `crates/hub/aos-hub-db/src/db/worker_jobs.rs:505`) all fence their SQL
  transitions. The remaining gap is that Worker queue job external side
  effects (provider/HTTP calls) verify and renew their claim before dispatch
  via `WorkerJobEffectFence::assert_live`, but still execute outside
  `complete_worker_job`
  ([RUN-8](runtime.md#run-8-worker-queue-jobs-enforce-record-first-claiming-and-fenced-follow-ups-while-external-effects-still-run-outside-the-completion-transaction)).
- **Status.** confirmed.
- **Consequence.** A stalled Worker queue consumer whose claim expires can
  still duplicate external side effects after takeover.
- **Support.** `admission_only_double_write`; `fenced_out`,
  `one_writer_per_generation`; `lease/takeover-fences-old-holder`,
  `lease-timed/stalled-holder-fenced-after-takeover`.
- **Kind.** correctness.

### CO-7 No stop-early rule for effects the database cannot fence

- **Requires.** A holder stops acting on effects outside the database
  `margin` (30 s) before its remembered expiry, starts an effect only if its
  whole time budget fits before that point, and renews every `heartbeat`
  (60 s for the controller lease).
- **Code today.** The placement scan has a 600 s lease and a 60 s heartbeat
  (`crates/hub/aos-hub-service/src/placement_scan.rs:39-40`, confirmed). No
  stop-early rule was found, and the object-store copy phase is reported to
  be unfenced. The margin and the controller heartbeat are constants chosen
  by the specification.
- **Status.** reported for the absence of the rule and for the copy phase.
- **Consequence.** A holder whose lease lapses during a provider call or an
  object-store copy lets that effect land after another replica has taken
  over, and nothing compares a token when it lands.
- **Support.** `no_takeover_while_acting`, `no_takeover_while_effect_lands`,
  `mayStart_mayAct`, `on_schedule_may_act`; `lease/acting-rule`,
  `lease/placement-scan-heartbeat`.
- **Kind.** design change.

## Epochs

### CO-11 No fairness rule for collectors

- **Requires.** A collector keeps the window from capture to apply short,
  retries with backoff, and after repeated losses takes a collection gate
  that is a fenced lease with an expiry, which advancing mutations check in
  their own transaction.
- **Code today.** Not a rule in the code or the design pages.
- **Status.** reported.
- **Consequence.** A steady stream of writers defeats every apply, and
  nothing is collected. The model proves only that an apply is always
  possible; the gate itself is not modelled.
- **Support.** `collector_can_apply`; `no_expiry_stuck` for a gate without
  an expiry; `epoch/collector-retries-after-loss`.
- **Kind.** design change.

## Jobs

### CO-13 Topology operation probe claims persist owner leases in SQL, while probe callers still do not thread claim tokens for renewal or fenced completion

- **Requires.** Every claimed job records an owner and an expiry, is
  reclaimable, and fences the previous owner by its claim counter.
- **Code today.** Pin-resolution stale reclaim (`CTL-7`, now conforming in
  [control.md](control.md#conforming)) and owner-fenced durable leases on
  `object_deletion_jobs` (`CACHE-7`, now conforming in
  [cache.md](cache.md#conforming)) are implemented, and all four
  `topology_operations` probe claim methods (`claim_domain_probe_operation`
  at `domains_mutations.rs:260`, `claim_route_probe_operation` at
  `routes_mutations.rs:51`, `claim_credential_probe_operation` at
  `credentials_mutations.rs:593`, `claim_network_policy_probe_operation` at
  `networks_mutations.rs:51`) now delegate to
  `claim_topology_operation_with_owner` (`operations_mutations.rs:1104`),
  recording an incarnation-bound owner lease (`TopologyOperationClaim` in
  `placement_scan_claims`, `records/topology.rs:990`) with
  `renew_topology_operation_claim` (`operations_mutations.rs:1297`),
  `update_topology_operation_fenced` (`:1352`), and
  `MAX_TOPOLOGY_OPERATION_CLAIMS = 18` lapse enforcement (formerly `CO-15`,
  now under [Conforming](#conforming)). The remaining gap is that the four
  probe wrappers discard the returned `TopologyOperationClaim` so
  `topology_probe.rs` does not yet thread `claim_token` through heartbeats
  or `update_topology_operation_fenced` (see also
  [CTL-6](control.md#ctl-6-operation-leases-are-start-times-and-child-writes-carry-no-claim)).
- **Status.** confirmed.
- **Consequence.** Durable owner leases, claim counting, and fenced
  completion primitives now exist in SQL for `topology_operations`, while
  `topology_probe.rs` callers still need to thread `claim_token` to fence
  concurrent completions after reclaim.
- **Support.** `Ownerless.ownerless_dilemma`; `claimed_can_exit`,
  `reclaim_fences_old_owner`; `job/crash-reclaim-same-request`,
  `job/stale-owner-completion-refused`,
  `job-timed/crashed-owner-reclaimed-after-lease`.
- **Kind.** lifetime.

### CO-14 Webhook request identity is per delivery rather than per attempt

- **Requires.** Request identity is the pair of job and attempt. A reclaim
  re-issues the same request; only a recorded failure starts a new one. An
  owner records a failure only for an attempt it knows had no effect or is
  safe to repeat, and otherwise lets the claim expire.
- **Code today.** Cache deletion job crash reclaim now preserves
  `attempt_count` and `request_id` under `max_claims`
  (`reclaim_stale_cache_gc_deletion_jobs`,
  `crates/hub/aos-hub-db/src/db/gc_topology/deletion_jobs.rs:1847`; see
  [cache.md](cache.md#conforming), formerly `CACHE-7`). The remaining gap is
  that webhook `attempts` increments when a failure is recorded
  (`crates/hub/aos-hub-native/src/webhook.rs:185-196`, confirmed), while the
  delivery identifier sent to the receiver is stable per delivery rather than
  per `(job, attempt)`.
- **Status.** confirmed for cache deletion reclaim and webhook attempts;
  reported for the webhook delivery identifier.
- **Consequence.** Cache deletion crash reclaims no longer burn retry budget
  or mint a new `request_id`, while a webhook receiver still sees one
  delivery identifier across distinct retry attempts.
- **Support.** `claim_keeps_request`, `heartbeat_keeps_request`,
  `fail_new_request`; `job/crash-reclaim-same-request`,
  `job/fail-backoff-retry`.
- **Kind.** design change.

### CO-17 No generic dependency rule

- **Requires.** Only `succeeded` satisfies a dependency. A dependent of a
  dead job is recorded dead by `cascade` or abandoned; it never runs.
- **Code today.** Pin-resolution jobs and boundary activation are reported
  to require each job's own postcondition. No generic dependency rule was
  found; `cascade` and its reason are additions of the specification.
- **Status.** reported.
- **Consequence.** A rule that treats any terminal prerequisite as satisfied
  runs work an operator stopped; a rule with no cascade leaves the dependent
  blocked until an operator abandons it.
- **Support.** `lax_release_runs_after_abandon`; `stalled_not_released`,
  `stalled_step`, `stalled_can_cascade`;
  `job/abandoned-prerequisite-blocks`, `job/dependency-release`,
  `job-timed/dead-prerequisite-cascades`.
- **Kind.** design change.

### CO-19 Prune rule and retention

- **Requires.** Prune only terminal rows past retention that no row lists as
  a prerequisite. Retention exceeds the longest time a submitter might retry
  a submit with the same identity, because a pruned identity can be
  submitted again.
- **Code today.** Not examined. Seven days is a proposal.
- **Status.** reported.
- **Consequence.** A dependent loses the prerequisite that releases or dooms
  it, or a retried submit creates a finished job again.
- **Support.** `prune_keeps_live`, `prune_respects_retention`, `Inv.prune`,
  `terminal_can_be_pruned`; `job/prune-retention`.
- **Kind.** design change.

### CO-21 A heartbeat can extend a claim without limit

- **Requires.** A worker bounds the work it does under one claim and then
  records an outcome or stops renewing. A heartbeat is not progress.
- **Code today.** The webhook worker bounds its POST by a timeout
  (`crates/hub/aos-hub-native/src/webhook.rs`). No rule forbids a worker
  from renewing a claim forever without an outcome; other job kinds were not
  examined.
- **Status.** reported.
- **Consequence.** A worker that renews forever holds its job claimed
  forever. The fair-run exit assumes that claims keep being resolved, and
  such a worker breaks that assumption.
- **Support.** `beat_keeps`, `finishes_eventually`;
  `job-timed/heartbeat-is-not-progress`, `job/heartbeat-extends-claim`.
- **Kind.** lifetime.

## Clocks and liveness

### CO-20 The loops that the exits assume are not checked

- **Requires.** Every replica that can do a lease's work runs the
  acquisition attempt on a timer for as long as it runs. Every worker runs
  the claim query on a timer. The scheduler revisits every blocked job.
- **Code today.** Not examined for each controller; the periods of the
  loops are not confirmed.
- **Status.** reported.
- **Consequence.** A lease or job that can be taken is taken only if some
  process keeps trying. Without the loop, an orphaned lease or a due job
  waits indefinitely although no state is stuck. With it, a crashed
  controller's work resumes between 295 and 305 seconds after its last
  renewal plus the timer's period, and a webhook's next attempt can start
  within 55 seconds of a claim after a first failure.
- **Support.** `reacquired_eventually`, `finishes_eventually`,
  `blocked_finishes_eventually`, `takeover_by`, `takeover_not_before`,
  `next_attempt_by`, `webhook_next_attempt`;
  `lease-timed/slow-clock-takes-over-at-lifetime-plus-skew`,
  `job-timed/next-attempt-within-lease-plus-backoff-plus-skew`,
  `job-timed/blocked-job-released-by-scheduler`.
- **Kind.** lifetime.

### CO-22 No single skew bound for the deployment

- **Requires.** A deployment has one skew bound, `Hub.Clock.Skew.standard`
  (5 s). Every component's own skew constant is tied to it in one of two
  ways: a constant the component assumes is at least the bound, and a bound
  the component derives from stricter clock qualification is at most it.
- **Code today.** Not a documented Hub constant. The value of 5 s is the
  specification's choice, taken from the 5 s future tolerance of signed
  native and Worker plans.
- **Status.** reported.
- **Consequence.** A component that assumes a tighter bound than the
  deployment provides relies on an agreement between clocks that may not
  hold.
- **Support.** `assumed_sound`, `established_sound`,
  `tighter_assumption_unsound`, `identity_assumes`, `authority_establishes`;
  `clock-skew/tighter-assumption-inconsistent`,
  `clock-skew/bound-loosened-to-thirty`.
- **Kind.** design change.

### CO-23 The skew bound is not checked against the timings that rely on it

- **Requires.** The skew bound is smaller than the lease margin, the lease
  lifetime less two heartbeats, the job claim lease, the base retry delay,
  the settlement wait less the landing bound, and the receipt wait. The
  check is executable and belongs at deploy time.
- **Code today.** Not a rule in the code or the design pages.
- **Status.** reported.
- **Consequence.** With a bound that breaks an inequality, a holder that
  renews on schedule can be taken over, a claim just granted can be
  reclaimed at once by a fast clock, a backoff can be erased, or a request
  an agreeing clock still considers in flight can be settled.
- **Support.** `Skew.Valid`, `Skew.standard_valid`,
  `Skew.standard_valid_placementScan`, `Skew.violations_nil_iff`,
  `on_schedule_never_lapsed`, `fresh_claim_not_reclaimable`,
  `retry_delay_respected`, `settled_past_landing_for_all`;
  `clock-skew/deployed-constants-valid`, `clock-skew/margin-too-small`,
  `clock-skew/schedule-too-tight`, `clock-skew/claim-too-short`,
  `clock-skew/backoff-too-short`, `clock-skew/settlement-too-soon`,
  `clock-skew/receipt-too-soon`, `clock-skew/lease-skew-differs`,
  `job-timed/fresh-claim-not-reclaimable-under-skew`.
- **Kind.** design change.

## Conforming

The controller lease guard also requires an unexpired lease on the writer's
clock for writes and renewals (`controller_leases.rs:94`, `:119-120`,
confirmed), which only refuses more than the specification. Controller
leases have no release; the specification's token-fenced release is
optional, and a shutdown is modelled as a crash, which matches the
supervisor cancelling its loops, awaiting them up to a timeout, and dropping
them (`crates/hub/aos-hub-native/src/supervisor.rs:303-314`, confirmed).
Webhook deliveries use a UUID claim token
(`crates/hub/aos-hub-db/src/db/queries/runtime/coordination_mutations.rs:992-1003`,
`:1039-1043`, confirmed), which is a unique name for the claim number. The
webhook backoff schedule, six attempts, and 30 second claim match
(`crates/hub/aos-hub-model/src/webhook.rs:38-48`,
`crates/hub/aos-hub-native/src/webhook.rs:196`, `:219`, confirmed). The
Worker passes a reading 60 seconds ahead with the same 30 second claim
(`crates/hub/aos-hub-worker/src/lib.rs:3749`, confirmed); that is harmless
because completion is fenced by the claim. Per-instance collector identities
and per-acquisition OCI inventory lease tokens (formerly `CO-6`) now use fresh
UUIDv4 entropy: `inventory_collector_identities` generates unique per-replica
collector and seed identifiers
(`crates/hub/aos-hub-native/src/main.rs:2088`, `:2948-2959`, confirmed), and
`inventory_claim_token` salts the hash with a fresh UUIDv4 nonce on each
acquisition
(`crates/hub/aos-hub-service/src/oci_inventory_controller.rs:1734-1739`,
confirmed). Stalled applying OCI collection runs (formerly `CO-5`) now have
both automatic 24-hour stalled-action failure recovery and operator
cancellation (`cancel_stalled_applying_oci_gc_run`,
`crates/hub/aos-hub-db/src/db/oci_gc/cancel.rs:120`,
`crates/hub/aos-hub-db/src/db/oci_gc/worker.rs:1340-1451`,
`crates/hub/aos-hub-service/src/oci_gc_controller.rs:157`, confirmed),
releasing `oci_gc_registry_locks` cleanly without route-change epoch
wedging. Cache write-ticket lifecycle transitions (formerly `CO-8`, confirmed)
now advance `cache_gc_state.epoch` in their own committing transactions across
`begin_cache_write_ticket`, `activate_cache_write_ticket_statements`,
`begin_presigned_cache_write_ticket`, `abort_cache_write_ticket_statements`,
`begin_cache_replication_write_ticket`, `complete_cache_replication_write_ticket`,
and expired-ticket recovery/reap
(`crates/hub/aos-hub-db/src/db/gc_topology/write_tickets.rs:218`, `:428`,
`:496`, `:896`, `:941`, `:985`, `:1719`, `:1808`, `:1865`, `:2057`, `:2222`,
`applied_plans_valid`). Bounded claim-lapse caps (formerly `CO-15`,
confirmed) are now enforced across all four durable job tables:
`object_deletion_jobs` (`max_claims = 30`, `migration-0022`,
`deletion_jobs.rs:1847`), `topology_operations`
(`MAX_TOPOLOGY_OPERATION_CLAIMS = 18`, `records/topology.rs:988`,
`operations_mutations.rs:1104`, `:1146`), `worker_job_executions`
(`MAX_WORKER_JOB_CLAIMS = 18`, `worker_jobs.rs:22`, `:56`, `:244`), and
`webhook_deliveries` (`MAX_WEBHOOK_DELIVERY_CLAIMS = 18`,
`records/webhooks.rs:5`, `coordination_mutations.rs:1191`,
`coordination_reads.rs:688`, `attempts_bounded`, `lapse_settles`,
`job/claims-exhausted-lapse`).
