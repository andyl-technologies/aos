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
  is the model's template. The publish lease, the registry index build lease,
  and the Worker job claim are reported to gate admission only. See
  [PUB-P1](publication.md#pub-p1-the-publish-lease-fences-no-publication-transition),
  [PUB-I1](publication.md#pub-i1-index-install-does-not-check-the-build-owner), and
  [RUN-8](runtime.md#run-8-queue-executions-create-the-row-on-delivery).
- **Status.** reported for the three admission-only leases.
- **Consequence.** A holder that stalls past its expiry and resumes writes
  alongside its successor.
- **Support.** `admission_only_double_write`; `fenced_out`,
  `one_writer_per_generation`; `lease/takeover-fences-old-holder`,
  `lease-timed/stalled-holder-fenced-after-takeover`.
- **Kind.** correctness.

### CO-5 The OCI collection lock has no expiry

- **Requires.** Every lock expires or has an owner-recoverable release.
- **Code today.** `oci_gc_registry_locks` still has only `registry_id`,
  `run_id`, and `acquired_at`, with no `expires_at` or owner token column
  (`crates/hub/aos-hub-db/src/db/schema.sql:2548-2552`). `finalize_ready_oci_gc`
  and `finalize_failed_oci_gc_generation`
  (`crates/hub/aos-hub-db/src/db/oci_gc/worker.rs:896-1377`) now enforce a
  bounded lock expiry (`OCI_GC_FAILED_RUN_LOCK_EXPIRY_SECONDS`) and release
  `oci_gc_registry_locks` on terminal failures once every placement action is
  in `confirmed_absent` or `failed`. Runs that stall with non-terminal
  (`pending` or `claimed`) placement actions still have no lock-level expiry
  or owner-recoverable release.
- **Status.** confirmed.
- **Consequence.** With [OCI-7](oci.md#oci-7-an-applying-collection-run-has-no-exit),
  terminal failed runs now release their registry lock after the expiry
  window, but a run stalled with non-terminal actions can still hold the
  registry lock indefinitely.
- **Support.** `no_expiry_stuck`; `reacquirable`, `reacquired_eventually`;
  `lease/crash-then-takeover`, `lease-timed/crash-then-takeover-at-expiry`.
- **Kind.** lifetime.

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
  apply now serializes against it via lock-first; see
  [sql.md](sql.md#conforming) and
  [SQL-7](sql.md#sql-7-on-mysql-a-lock-first-guard-must-be-read-by-a-locking-read)).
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

### CO-13 Claimed rows without an owner or a reclaim path

- **Requires.** Every claimed job records an owner and an expiry, is
  reclaimable, and fences the previous owner by its claim counter.
- **Code today.** Topology operations are claimed by `resource_version` with
  a start-time cutoff, no owner recorded, never renewed
  (`crates/hub/aos-hub-db/src/db/queries/topology/domains_mutations.rs:265-269`;
  120 seconds at `crates/hub/aos-hub-service/src/topology_probe.rs:1701`),
  confirmed. `object_deletion_jobs` has `state` and `started_at` and no
  owner, token, or expiry column in the part of the definition that was read
  (`crates/hub/aos-hub-db/src/db/schema.sql:3390-3420`), partly confirmed.
  Pin-resolution jobs left `running` are reported to have no reclaim path;
  see [CTL-7](control.md#ctl-7-pin-jobs-are-not-reclaimable).
- **Status.** confirmed for topology operations; reported otherwise.
- **Consequence.** A row with no owner and no expiry is either stuck after a
  crash or, if re-issued on a timer, run twice.
- **Support.** `Ownerless.ownerless_dilemma`; `claimed_can_exit`,
  `reclaim_fences_old_owner`; `job/crash-reclaim-same-request`,
  `job/stale-owner-completion-refused`,
  `job-timed/crashed-owner-reclaimed-after-lease`.
- **Kind.** lifetime.

### CO-14 Request identity is per delivery, not per attempt

- **Requires.** Request identity is the pair of job and attempt. A reclaim
  re-issues the same request; only a recorded failure starts a new one. An
  owner records a failure only for an attempt it knows had no effect or is
  safe to repeat, and otherwise lets the claim expire.
- **Code today.** Webhook `attempts` increments when a failure is recorded
  (`crates/hub/aos-hub-native/src/webhook.rs:185-196`, confirmed). The
  delivery identifier sent to the receiver is reported to be stable for the
  whole delivery.
- **Status.** reported for the identifier.
- **Consequence.** A receiver cannot tell a repeat of one attempt from a new
  attempt.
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
confirmed).
