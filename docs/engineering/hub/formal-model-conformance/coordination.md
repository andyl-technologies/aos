# Conformance: clocks, leases, epochs, and jobs

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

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
  `one_writer_per_generation`.
- **Kind.** correctness.

### CO-5 The OCI collection lock has no expiry

- **Requires.** Every lock expires or has an owner-recoverable release.
- **Code today.** `oci_gc_registry_locks` has `registry_id`, `run_id`, and
  `acquired_at`, with no expiry and no owner token
  (`crates/hub/aos-hub-db/src/db/schema.sql:2548-2552`).
- **Status.** confirmed.
- **Consequence.** With [OCI-7](oci.md#oci-7-an-applying-collection-run-has-no-exit),
  a run that cannot finish holds the registry forever.
- **Support.** `no_expiry_stuck`; `reacquirable`.
- **Kind.** lifetime.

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
  `reclaim_fences_old_owner`.
- **Kind.** lifetime.

Smaller items:

| Item | Requires | Code today | Status | Kind |
| --- | --- | --- | --- | --- |
| CO-6 | Lease tokens are unique per acquisition; prefer the generation number (`counted_fresh`, `reused_token_double_write`). | Collector identifiers are static strings (`crates/hub/aos-hub-native/src/main.rs:2094-2099`). The inventory claim token is covered by [OCI-6](oci.md#oci-6-the-inventory-lease-token-is-derived-not-unique). | confirmed | correctness |
| CO-7 | A holder stops acting on effects the database cannot fence `margin` (30 s) before its remembered expiry and renews every `heartbeat` (`no_takeover_while_acting`). | Placement scan has a 600 s lease and 60 s heartbeat (`crates/hub/aos-hub-service/src/placement_scan.rs:39-40`, confirmed). No stop-early rule was found. | reported for the absence | design change |
| CO-8 | Every mutation that can invalidate a collection advances the epoch; skipping needs a proof of harmlessness (`applied_plans_valid`, `Sweep.quiet_ref_deletes_referenced`). | See [SQL-1](sql.md#sql-1-collection-apply-and-ticket-begin-share-no-backed-exclusion): ticket begin does not advance. Ticket activate and abort are reported not to. | reported | correctness |
| CO-11 | Collectors keep the capture-to-apply window short, retry with backoff, and after repeated losses take a collection gate that is a fenced lease. | Not a rule in the code. The gate itself is not modelled. | reported | design change |
| CO-14 | Request identity is (job, attempt): a reclaim re-issues the same request and only a recorded failure starts a new one (`claim_keeps_request`, `fail_new_request`). | Webhook `attempts` increments on a recorded failure (`crates/hub/aos-hub-native/src/webhook.rs:185-196`, confirmed). The delivery identifier is reported stable for the whole delivery. | reported for the identifier | design change |
| CO-15 | A second bound, `maxClaims`, and a `lapse` step end a job whose workers crash before recording a failure (`attempts_bounded`). | Not in the code. The value 18 is a proposal. | reported | lifetime |
| CO-17 | Only `succeeded` satisfies a dependency; `cascade` gives dependents of a dead job an automatic exit (`stalled_can_cascade`, `lax_release_runs_after_abandon`). | No generic dependency rule was found. | reported | design change |
| CO-19 | Prune only terminal rows past retention that no row references; retention exceeds any submitter's retry horizon. | Seven days is a proposal. | reported | design change |

Already conforming: the controller lease guard also requires an unexpired
lease on the writer's clock for writes and renewals
(`controller_leases.rs:94`, `:119-120`, confirmed), which only refuses more
than the specification; webhook deliveries use a UUID claim token
(`crates/hub/aos-hub-db/src/db/queries/runtime/coordination_mutations.rs:992-1003`,
`:1039-1043`, confirmed); the webhook backoff schedule, six attempts, and 30
second claim match (`crates/hub/aos-hub-model/src/webhook.rs:38-48`,
`crates/hub/aos-hub-native/src/webhook.rs:196`, `:219`, confirmed). The
specification adds an optional token-fenced lease release; nothing requires
it.
