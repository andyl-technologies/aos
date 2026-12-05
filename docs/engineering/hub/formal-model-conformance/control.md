# Conformance: control plane

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

Every line citation on this page was taken from a reading of the cited
file made for this purpose and not re-opened when the specification was
written. All entries are therefore **reported**, except the two conforming
items at the end, which are **confirmed**.

### CTL-2 Apply is several transactions

- **Requires.** Commit is one transaction: the plan's status
  compare-and-swap, the mutation, the result, the audit record, and the
  outbox event.
- **Code today.** Same-batch apply exists for a few kinds. Everything else
  runs `begin_control_plan_apply`, the mutation, then `complete_control_plan`
  as separate transactions
  (`crates/hub/aos-hub-service/src/service/operations/administration/configuration_helpers.rs:153-216`).
  Outcome recovery after a crash between them is missing for route, gateway,
  endpoint create, instance settings, and OCI namespace. Reservation is
  re-entrant for the same key
  (`crates/hub/aos-hub-db/src/db/queries/topology/operations_mutations.rs:279-299`).
- **Status.** reported.
- **Consequence.** A crash after the mutation leaves the plan reserved
  forever and the retry cannot learn the outcome; two requests with one key
  can both mutate.
- **Support.** `applied_at_most_once`, `applied_has_effect`,
  `commit_retry_reads_result`; counterexamples
  `SplitApply.reserved_forever_after_crash`,
  `DoubleApply.same_key_applies_twice`.
- **Kind.** correctness and lifetime.

### CTL-4 Reserved plans are pruned and expiry is checked outside the database

- **Requires.** Reserve and commit refuse at or after expiry on the
  committing transaction's clock; a reaper records expiry; only terminal
  plans past retention are pruned.
- **Code today.** Expiry is checked in the service layer only
  (`configuration_helpers.rs:136`, `:180-186`); pruning deletes expired
  unapplied plans including reserved ones
  (`crates/hub/aos-hub-db/src/db/retention_prune.rs:451-487`).
- **Status.** reported.
- **Consequence.** With CTL-2, pruning a reserved plan whose mutation landed
  erases the only record of the apply.
- **Support.** `expired_never_applies`, `open_plan_can_expire`,
  `plan_can_be_removed`.
- **Kind.** correctness.

### CTL-6 Operation leases are start times with unfenced child writes

- **Requires.** An operation is a leased job with a claim counter and
  heartbeat; every child write carries the claim and the target's desired
  generation.
- **Code today.** The claim uses `started_at` as the lease clock
  (`crates/hub/aos-hub-db/src/db/queries/topology/routes_mutations.rs:54-60`),
  120 seconds with no renewal
  (`crates/hub/aos-hub-service/src/topology_probe.rs:1701`, `:2694`), no
  owner token. `reconcile_route` writes are unfenced
  (`crates/hub/aos-hub-db/src/db/topology.rs:4472-4483`).
- **Status.** reported. [CO-13](coordination.md#co-13-claimed-rows-without-an-owner-or-a-reclaim-path)
  confirms the claim statement and the 120 seconds independently.
- **Consequence.** A superseded controller's write lands after the new
  one's.
- **Support.** `child_by_current_claim`, `reclaim_fences_children`;
  counterexample `StartTimeLease.stale_write_lands_last`.
- **Kind.** correctness.

### CTL-7 Pin jobs are not reclaimable

- **Requires.** A pin job is an operation: a dead worker's claim lapses and
  the job is reclaimed or failed.
- **Code today.** No running-to-pending path exists
  (`crates/hub/aos-hub-db/src/db/delivery_identity.rs:2939`, `:3183-3189`,
  `:3577`, `:3604`).
- **Status.** reported.
- **Consequence.** A pin job whose worker died stays running, and the
  boundary activation behind it never proceeds.
- **Support.** `running_can_exit`, `acted_after_prerequisites`; vector
  `topology-operation/stuck-pin-job-reclaimed`.
- **Kind.** lifetime.

### CTL-12 The outbox insert is unchecked and the drainer stops at the first failure

- **Requires.** A mutation and its outbox event commit in one checked
  transaction. The drainer settles any pending well-formed event; a malformed
  or exhausted event is dead-lettered with an audit row. Audit reads never
  drain.
- **Code today.** Unchecked inserts at route create and update
  (`crates/hub/aos-hub-db/src/db/topology.rs:3279-3292`, `:3840-3853`); the
  drain takes 10 events oldest first and returns on the first failure
  (`operations_mutations.rs:1126-1229`); audit reads drain
  (`crates/hub/aos-hub-db/src/db/queries/administration/audit_reads.rs:24`).
- **Status.** reported.
- **Consequence.** A mutation can commit with no event, so no audit record
  and no delivery; one malformed event blocks every later event and fails
  audit reads.
- **Support.** `one_event_per_mutation`, `pending_can_settle`,
  `read_changes_nothing`; counterexamples
  `UncheckedOutbox.mutation_without_event`, `HeadOfLine.blocked_forever`.
- **Kind.** correctness and lifetime.

### CTL-13 Audit records are written after commit and errors dropped

- **Requires.** Every audit record is written in the mutation's transaction
  or derived from its outbox event.
- **Code today.** Twelve call sites log and drop an audit error after commit,
  for example `crates/hub/aos-hub-service/src/indexer/mod.rs:2110` and
  `crates/hub/aos-hub-service/src/service/oci_namespaces.rs:1121`; five more
  write audit in a separate transaction and propagate the error.
- **Status.** reported.
- **Consequence.** A mutation exists with no audit record and nothing
  retries.
- **Support.** `audit_exactly_once`; counterexample
  `BestEffortAudit.record_lost_forever`.
- **Kind.** correctness.

### Smaller control plane items

| Item | Requires | Code today | Kind |
| --- | --- | --- | --- |
| CTL-1 | A version token is (incarnation, revision); identities are reserved forever (`recreate_changes_token`, `RevisionOnly.replacement_accepts_old_plan`). | Topology resources return a plain integer version (`crates/hub/aos-hub-service/src/service.rs:2021-2028`); identity resources carry the incarnation. | correctness |
| CTL-3 | Plan-request idempotency is looked up before any mutable state (`plan_retry_returns_original`). | The lookup happens after reading mutable state for most kinds (`operations_mutations.rs:60-80`). | correctness |
| CTL-5 | Commit re-checks the actor's incarnation and permission in the commit step. | The plan binds them; whether permission is re-evaluated in the mutation's transaction was not checked. | correctness |
| CTL-8 | Retry creates a successor operation; a terminal row stays terminal (`second_retry_refused`). | `mutate_topology_operation` reopens the same row in place (`operations_mutations.rs:767-875`). | design change |
| CTL-9 | Publish is a checked compare-and-swap on the head, forward only (`publish_moves_head`, `UncheckedPublish.published_but_not_head`). | Placement policy publish is a plain batch with a post-check of the revision (`crates/hub/aos-hub-db/src/db/placement_policy.rs:838-885`). | correctness |
| CTL-10 | A dependent's reference includes the referenced row's state; enabling a route takes its pin in the same step (`enabled_route_has_pin`, `UncheckedPin.enabled_without_pin`). | The routes foreign key omits state (`crates/hub/aos-hub-db/src/db/schema.sql:5128-5129`); route pin inserts are unchecked (`topology.rs:3149-3252`, `:3703-3802`). | correctness |
| CTL-11 | A URL reservation is one permanent unique key (`url_owner_forever`). | A unique key per key version plus a cross-keyring anti-join (`schema.sql:166-175`, `topology.rs:2996-3005`), which is the write-skew shape. | correctness |
| CTL-15 | One POST per claim, or a batch bounded by the lease: `batch * postTimeout + margin <= lease` (`post_ends_before_reclaim`, `unbounded_batch_overlaps`). | Native claims 100 deliveries under one 30 second lease and posts sequentially with a 15 second timeout (`crates/hub/aos-hub-native/src/webhook.rs:219`, `:50`). The acknowledgement is fenced, so the row stays correct; subscribers get avoidable duplicates. | design change |
| CTL-16 | The webhook signature covers delivery identifier, timestamp, and body (`replay_expires`, `bodyOnly_replay_forever`). This is a wire-format change that needs a versioned header. | Body-only signature (`crates/hub/aos-hub-model/src/webhook.rs:283-293`). | design change |
| CTL-17 | Deleting a webhook sets a permanent flag and terminates its deliveries (`deleted_webhook_inert`). A judgement about delivery history, held with less confidence than the others. | `ON DELETE CASCADE` (`schema.sql:702`). | design change |
| CTL-18 | Every cap is charged inside the transaction that creates the thing (`never_over_cap`, `CheckThenAct.cap_exceeded`). | The registries-per-organization cap and the organizations-per-owner cap are check-then-act (`crates/hub/aos-hub-db/src/db/queries/registries/configuration_helpers.rs:174-177`, `crates/hub/aos-hub-service/src/service/operations/tenancy/organizations_helpers.rs:70-82`). Upload bytes and the webhook cap are already charged in the transaction. | correctness |
| CTL-19 | Revert is an ordinary change at the change-set's version (`revert_only_latest`). | Change-set apply is separate statements and only tests call apply and revert (`crates/hub/aos-hub-service/src/config/mod.rs:385-456`). | design change |

Already conforming (confirmed): the webhook retry delay and six attempts
(`crates/hub/aos-hub-model/src/webhook.rs:301-306`, `:40`); the cutover
ledger's accepted sequences and write-open counts
(`crates/cli/aos-cli/src/commands/hub_cutover_verify/semantics.rs:2056-2148`,
`:2402-2431`).
