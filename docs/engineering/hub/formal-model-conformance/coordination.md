# Conformance: clocks, leases, epochs, and jobs

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

## Leases

### CO-1 Leases that gate admission only

- **Requires.** Every lease write is fenced by token in the transaction of
  the write it protects.
- **Code today.** The controller lease does this
  (`crates/hub/aos-hub-db/src/db/controller_leases.rs:79-107`, confirmed) and
  is the model's template, and registry index install now compares its
  starting generation (`PUB-I1`). However, `publish_leases` still gates
  admission only (zero publication transitions check it,
  [PUB-P1](publication.md#pub-p1-the-publish-lease-fences-no-publication-transition)),
  and Worker queue job effects still execute outside `complete_worker_job`
  without the claim token
  ([RUN-8](runtime.md#run-8-queue-claim-is-atomic-but-rows-are-still-created-on-delivery-and-effects-run-unfenced)).
- **Status.** confirmed.
- **Consequence.** A holder that stalls past its expiry and resumes writes
  alongside its successor.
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

### CO-8 Mutations that can invalidate a collection without advancing the epoch

- **Requires.** Every mutation that can invalidate a collection advances the
  epoch in its own transaction. A mutation class may skip the advance only
  with a proof that it cannot invalidate any valid plan.
- **Code today.** `docs/engineering/hub/retention-and-gc.md`, "Portable cache
  epoch", lists the mutation classes that advance the epoch and includes the
  creation, completion, or cancellation of an object-mutation fence
  (confirmed). Ticket begin still does not advance the epoch (PostgreSQL
  apply now serializes against it via lock-first on both PostgreSQL and MySQL;
  see [sql.md](sql.md#conforming)).
  Ticket activate and abort are reported not to advance it.
- **Status.** reported.
- **Consequence.** A plan captured before a writer starts to depend on an
  object is applied after it and deletes the object.
- **Support.** `Sweep.quiet_ref_deletes_referenced`; `applied_plans_valid`,
  `Sweep.referenced_stored`, `Sweep.ref_not_harmless`;
  `epoch/quiet-ref-must-bump`, `epoch/apply-stale-epoch-refused`.
- **Kind.** correctness.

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

### CO-13 Claimed rows without an owner or renewal

- **Requires.** Every claimed job records an owner and an expiry, is
  reclaimable, and fences the previous owner by its claim counter.
- **Code today.** Pin-resolution stale reclaim is now implemented
  ([control.md](control.md#conforming), formerly `CTL-7`), and
  `reclaim_stale_cache_gc_deletion_jobs` reclaims timed-out `running`
  deletion jobs while hiding fresh running jobs from peer replicas
  (`crates/hub/aos-hub-db/src/db/gc_topology/deletion_jobs.rs`). However,
  `object_deletion_jobs` (`crates/hub/aos-hub-db/src/db/schema.sql:3390-3425`)
  still lacks explicit owner, claim-token, and `lease_expires_at` columns,
  and topology operations (`domains_mutations.rs:265-269`, 120 seconds at
  `topology_probe.rs:1701`) still record no owner and have no renewal.
- **Status.** confirmed.
- **Consequence.** Stale pin and cache deletion jobs are now reclaimable,
  but without an owner token and claim counter a reclaimed worker is not
  uniformly fenced on external effects.
- **Support.** `Ownerless.ownerless_dilemma`; `claimed_can_exit`,
  `reclaim_fences_old_owner`; `job/crash-reclaim-same-request`,
  `job/stale-owner-completion-refused`,
  `job-timed/crashed-owner-reclaimed-after-lease`.
- **Kind.** lifetime.

### CO-14 Request identity is per delivery, not per attempt, and deletion reclaim burns attempt count

- **Requires.** Request identity is the pair of job and attempt. A reclaim
  re-issues the same request; only a recorded failure starts a new one. An
  owner records a failure only for an attempt it knows had no effect or is
  safe to repeat, and otherwise lets the claim expire.
- **Code today.** Webhook `attempts` increments when a failure is recorded
  (`crates/hub/aos-hub-native/src/webhook.rs:185-196`, confirmed), while the
  delivery identifier sent to the receiver is stable per delivery rather than
  per `(job, attempt)`. Similarly, `reclaim_stale_cache_gc_deletion_jobs`
  (`crates/hub/aos-hub-db/src/db/gc_topology/deletion_jobs.rs`) increments
  `attempt_count` on crash reclaim and mints a fresh `request_id` on next
  claim instead of re-issuing the same request under a separate `maxClaims`
  bound.
- **Status.** confirmed for cache deletion reclaim and webhook attempts;
  reported for the webhook delivery identifier.
- **Consequence.** A receiver or guard cannot distinguish a crash-reclaim
  repeat of one attempt from a new attempt, and crash reclaims burn the
  deletion job's retry budget.
- **Support.** `claim_keeps_request`, `heartbeat_keeps_request`,
  `fail_new_request`; `job/crash-reclaim-same-request`,
  `job/fail-backoff-retry`.
- **Kind.** design change.

### CO-15 No bound on claims

- **Requires.** A second bound, `maxClaims`, and a `lapse` step end a job
  whose workers crash before recording a failure.
- **Code today.** Not in the code. The value 18, three claims per attempt,
  is a proposal.
- **Status.** reported.
- **Consequence.** A job that stops every worker that touches it never
  records a failure and is reclaimed forever.
- **Support.** `attempts_bounded`, `claimed_can_exit`, `lapse_settles`;
  `job/claims-exhausted-lapse`, `job-timed/claims-exhausted-job-lapses`.
- **Kind.** lifetime.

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
wedging.
