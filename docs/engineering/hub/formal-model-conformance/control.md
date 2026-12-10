# Conformance: control plane

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

Code paths on this page abbreviate `db/` for `crates/hub/aos-hub-db/src/db/`
and `svc/` for `crates/hub/aos-hub-service/src/`. Other paths are relative to
the repository root. An entry is **confirmed** when the cited lines were
opened and read; where part of an entry was not opened, its status line says
which part.

## Plan and apply

### CTL-1 Topology version tokens carry no incarnation

- **Requires.** A resource version token is the pair (incarnation,
  revision). Stable identities are reserved forever, and a create needs an
  identity no resource ever had.
- **Code today.** Topology resources return a plain integer version
  (`svc/service.rs:2021-2028`). Identity resources use
  `"{version}@{incarnation|legacy}"` (`svc/service.rs:2030-2032`). Binding
  reservations and tombstones exist for some kinds
  (`db/007-catalogue-lifetimes.sql:35-44`,
  `db/migration-0018-binding-id-tombstones.sql:1-6`).
- **Status.** confirmed.
- **Consequence.** A plan computed for a deleted resource can apply to the
  resource created under the same key, whose first revision has the same
  number.
- **Support.** `recreate_changes_token`, `stale_refused`,
  `spent_never_current`; counterexample
  `RevisionOnly.replacement_accepts_old_plan`; vector
  `plan-apply/recreated-incarnation-refused`.
- **Kind.** correctness.

### CTL-2 Apply is several transactions

- **Requires.** Commit is one transaction: the plan's status
  compare-and-swap, the mutation, the result, the audit record, and the
  outbox event.
- **Code today.** Same-batch apply exists for identity provider set and
  remove (`db/queries/identity/principals_mutations.rs:178`, `:239`),
  invitations (`db/queries/identity/membership_mutations.rs:692`, `:815`),
  organization domain claim, verify, and release, and the storage-authority
  decision (`db/storage_authority.rs:138`). Everything else runs
  `begin_control_plan_apply`, the mutation, then `complete_control_plan` as
  separate transactions
  (`svc/service/operations/administration/configuration_helpers.rs:153-216`).
  Outcome recovery after a crash between them is missing for route
  (`svc/service/operations/topology/routes_helpers.rs:809-875`), gateway
  (`svc/service/operations/topology/gateways_helpers.rs:500-541`), and
  endpoint create
  (`svc/service/operations/topology/endpoints_helpers.rs:637-656`).
  Reservation is re-entrant for the same key
  (`db/queries/topology/operations_mutations.rs:279-299`), and the completing
  statement does not require the reserving key (`:242-244`).
- **Status.** confirmed. Outcome recovery for instance settings and OCI
  namespace, which the same reading lists as missing, was not opened.
- **Consequence.** A crash after the mutation leaves the plan reserved
  forever and the retry cannot learn the outcome; two requests with one key
  can both mutate.
- **Support.** `store_changes_only_as_planned`, `applied_at_most_once`,
  `applied_has_effect`, `open_plan_has_no_effect`,
  `commit_retry_reads_result`; counterexamples
  `SplitApply.reserved_forever_after_crash`,
  `DoubleApply.same_key_applies_twice`; vectors
  `plan-apply/crash-after-reserve-resumes`,
  `plan-apply/concurrent-same-key-one-commit`.
- **Kind.** correctness and lifetime.

### CTL-3 Plan-request idempotency is looked up after mutable state is read

- **Requires.** A plan request with a known key returns the stored plan when
  the request matches and is refused as a reused key when it does not,
  before any permission or version check reads mutable state.
- **Code today.** The lookup
  (`db/queries/topology/operations_mutations.rs:60-80`) happens after reading
  mutable state for most kinds. It comes first for storage authority,
  delivery destination, identity provider remove, identity provider set
  (`svc/service/operations/identity/principals_plans.rs:37`), and the
  organization-domain kinds
  (`svc/service/operations/topology/domains_plans.rs:179`, `:269`). In the
  identity provider and domain kinds it still runs after
  `require_permission`, so in no kind does it run before the permission
  check.
- **Status.** confirmed.
- **Consequence.** An exact retry of a plan request can be refused, or
  answered with a different plan, once the resource has moved or the
  permission has changed since the first request.
- **Support.** `plan_retry_returns_original`, `plan_retry_no_effect`; vector
  `plan-apply/plan-retry-returns-original-after-apply`.
- **Kind.** correctness.

### CTL-4 Plan expiry is checked outside the database

- **Requires.** Reserve and commit refuse at or after expiry on the
  committing transaction's clock; a reaper records expiry; only terminal
  plans past retention are pruned.
- **Code today.** The plan lifetime is 15 minutes (`svc/service.rs:141`).
  Expiry is checked in the service layer only and does not stop a plan
  already reserved under the caller's key
  (`svc/service/operations/administration/configuration_helpers.rs:136`,
  `:180-186`); the database's begin and complete statements carry no expiry
  predicate, and no reaper transitions expired plans to an explicit terminal
  expired state. Pruning (`Database::prune_expired_topology_plans`,
  `db/retention_prune.rs:472-505`) now guards `AND p.apply_idempotency_key IS
  NULL` (`:481`), so reserved plans are preserved; only unapplied, unreserved
  expired plans older than operational retention are deleted.
- **Status.** confirmed.
- **Consequence.** An expired plan whose service-layer check races with
  expiry can still be reserved or completed in the database, and expired
  unreserved plans are deleted directly by retention pruning rather than
  transitioned through a terminal expired state.
- **Support.** `expired_never_applies`, `open_plan_can_expire`,
  `plan_can_be_removed`; vectors `plan-apply/expired-plan-refused`,
  `plan-apply/reserved-then-abandoned-expires`.
- **Kind.** correctness.

### CTL-5 Permission is re-checked outside the mutation's transaction, after the reservation

- **Requires.** The committing actor is the planning actor at the same
  incarnation and still holds the permission, and both are evaluated in the
  commit step that performs the mutation.
- **Code today.** Permission is re-evaluated at apply, but in the service
  layer, in a database call separate from the mutation, and after the
  reservation is written
  (`svc/service/operations/topology/routes_helpers.rs:765` replay lookup,
  `:777` `begin_control_plan_apply`, `:786` `load_control_plan`, `:790`
  `require_delivery_scope`, `:811` and `:861` mutation, `:878`
  `complete_control_plan`). The reserving and completing statements carry no
  actor, permission, or expiry predicate
  (`db/queries/topology/operations_mutations.rs:282-284`, `:242-244`). The
  actor's incarnation is compared in the service layer
  (`svc/service/authentication.rs:15-20`). Storage authority is the one apply
  that checks the actor and its live incarnation in the mutation's SQL
  (`db/storage_authority.rs:140-146`).
- **Status.** confirmed.
- **Consequence.** A permission revoked between the check and the mutation
  still applies, and a caller who lost the permission leaves the plan
  reserved.
- **Support.** `store_changes_only_as_planned`, `other_key_refused`; vectors
  `plan-apply/permission-lost-before-commit`,
  `plan-apply/actor-recreated-refused`.
- **Kind.** correctness.

### CTL-21 A plan over several resources is not applied in one checked batch

- **Requires.** A plan's body is a list of writes on distinct resources,
  each with its expected version. Commit applies all of them in one checked
  batch or none, and a plan request that names a resource or allocates an
  identity twice is refused.
- **Code today.** A plan carries the input versions of its kind in
  `input_versions_json`. Kinds that write several rows exist, and their
  apply is split as in [CTL-2](#ctl-2-apply-is-several-transactions).
- **Status.** reported. The kinds were not opened one by one.
- **Consequence.** A reviewed change can take effect on some of its
  resources and not others, and two plans that share a resource can both
  apply.
- **Support.** `commit_applies_every_change`, `moved_member_refuses_commit`,
  `racing_plans_one_winner`, `racing_loser_refused_forever`,
  `overlap_one_winner`; vectors `plan-apply/set-applies-every-resource`,
  `plan-apply/set-one-moved-resource-refuses-all`,
  `plan-apply/racing-overlapping-sets-one-winner`,
  `plan-apply/set-naming-a-resource-twice-refused`.
- **Kind.** correctness.

## Topology operations and revisions

### CTL-6 Operation leases are start times and child writes carry no claim

- **Requires.** An operation is a leased job with a claim counter and
  heartbeat; every child write carries the claim and the target's desired
  generation.
- **Code today.** The claim uses `started_at` as the lease clock
  (`db/queries/topology/routes_mutations.rs:54-60`), 120 seconds
  (`svc/topology_probe.rs:1701`) with no renewal (`:2694`) and no owner
  token. `reconcile_route` takes no operation id or claim; it is guarded by
  the route head's generation and digest (`db/topology.rs:4498-4499`,
  `:4541-4543`, `:4561-4563`). The operation row has no owner or claim
  column, but every claim bumps its `resource_version` and every row update
  requires it (`db/queries/topology/operations_mutations.rs:729`). The
  endpoint pin move is fenced by job, not operation, and an empty job
  identifier bypasses the fence (`db/delivery_identity.rs:3274-3276`).
- **Status.** confirmed.
  [CO-13](coordination.md#co-13-claimed-rows-without-an-owner-or-a-reclaim-path)
  confirms the claim statement and the 120 seconds independently.
- **Consequence.** Two runs at the same generation, after a reclaim or after
  a cancel and retry, are indistinguishable to the child writes. The earlier
  controller is stopped only at its final row update, so its child write can
  land after the new controller's.
- **Support.** `child_by_current_claim`, `reclaim_fences_children`,
  `advance_fences_children`, `children_by_rising_claims`; counterexamples
  `StartTimeLease.stale_write_lands_last`, `ownerless_dilemma`; vector
  `topology-operation/reclaim-fences-old-controller`.
- **Kind.** correctness.

### CTL-7 Pin jobs are not reclaimable

- **Requires.** A pin job is an operation: a dead worker's claim lapses and
  the job is reclaimed or failed.
- **Code today.** No running-to-pending path exists
  (`db/delivery_identity.rs:2939`, `:3183-3189`, `:3577`, `:3604`;
  `svc/topology_probe.rs:2193-2203`, `:2310-2313`).
- **Status.** confirmed.
- **Consequence.** A pin job whose worker died stays running, and the
  boundary activation behind it never proceeds.
- **Support.** `running_can_exit`, `acted_after_prerequisites`; vectors
  `topology-operation/stuck-pin-job-reclaimed`,
  `topology-operation/boundary-waits-for-pins`.
- **Kind.** lifetime.

### CTL-8 Retry reopens the failed operation row in place

- **Requires.** Retry of a failed or cancelled operation creates a successor
  operation bound to the target's current generation and records it under
  (operation, idempotency key). The failed row stays terminal, and an
  operation has at most one successor.
- **Code today.** `mutate_topology_operation` reopens the same row to
  pending (`db/queries/topology/operations_mutations.rs:767-875`). The
  reopen rewrites the state, clears the start time and the error, resets
  progress, and increments the resource version (`:812-822`); it keeps the
  target generation and digest the row was created for. The probe then
  requires the target still at that generation
  (`svc/topology_probe.rs:2619-2623`). The key table already has primary key
  (operation, idempotency key) (`db/schema.sql:1309-1320`).
- **Status.** confirmed.
- **Consequence.** A retry made after the target's desired state moved,
  which is the usual reason to retry, can only fail again, and a terminal
  row's recorded outcome is rewritten.
- **Support.** `mutation_key_once`, `second_retry_refused`,
  `retry_binds_current_generation`; counterexamples
  `InPlace.reopened_stale_never_acts`,
  `InPlace.reopen_after_advance_is_stale`; vector
  `topology-operation/retry-creates-one-successor`.
- **Kind.** design change.

### CTL-9 Placement policy publish is an unchecked batch

- **Requires.** Publish is a checked compare-and-swap on the head, forward
  only: it needs the revision building, the head at the expected version,
  and the revision newer than the head, and it moves the head, increments
  the version, and erases the observation together.
- **Code today.** Placement policy publish is a plain batch
  (`db/placement_policy.rs:838-876`) with a post-check of the revision only
  (`:881-885`).
- **Status.** confirmed.
- **Consequence.** A revision can be published while the head stays on
  another revision.
- **Support.** `publish_moves_head`, `published_not_beyond_head`,
  `head_is_published`; counterexample
  `UncheckedPublish.published_but_not_head`; vector
  `revision/stale-head-publish-refused`.
- **Kind.** correctness.

### CTL-10 Route references omit the revision's state and route pin inserts are unchecked

- **Requires.** A dependent's reference includes the referenced revision's
  state, constrained to published. Revoke and prune need no dependents and
  not the head. Enabling a resource that needs a pin takes its pin in the
  same checked step.
- **Code today.** Grant pin foreign keys include the state with a CHECK
  (`db/schema.sql:2253-2255`, `:4238-4240`, `:5180-5181`, `:1401`). The
  routes foreign key omits the state (`:5128-5129`). Route pin inserts are
  unchecked on create (`db/topology.rs:3149-3252`) and on update
  (`:3703-3802`). Credential revisions have composite keys without the
  state.
- **Status.** confirmed. The absence of a single-revision revoke path for
  credentials was not checked.
- **Consequence.** A route can be enabled holding no pin, and the grant
  generation it reaches through can then be revoked under it.
- **Support.** `dependents_published`, `referenced_not_removable`,
  `enabled_route_has_pin`, `rotation_coexists`; counterexample
  `UncheckedPin.enabled_without_pin`; vectors
  `revision/route-enable-takes-pin`,
  `revision/pin-on-unpublished-grant-refused`.
- **Kind.** correctness.

### CTL-11 URL uniqueness across keyrings is an anti-join

- **Requires.** A URL reservation is one permanent unique key on a digest
  that does not depend on the keyring version.
- **Code today.** A unique key per key version
  (`db/schema.sql:166-175`) plus a cross-keyring `NOT EXISTS` anti-join
  (`db/topology.rs:2996-3005`). The anti-join is a predicate read, which
  under statement-snapshot isolation is the write-skew shape.
- **Status.** confirmed.
- **Consequence.** Two concurrent reservations of one URL under different
  key versions can both commit.
- **Support.** `url_owner_forever`, `uniqueKey_at_most_one`; counterexample
  `writeSkew_reached`; vector `revision/url-reservation-permanent`.
- **Kind.** correctness.

## Outbox, audit, and webhooks

### CTL-12 The outbox insert is unchecked and the drainer stops at the first failure

- **Requires.** A mutation and its outbox event commit in one checked
  transaction. The drainer settles any pending well-formed event; a malformed
  or exhausted event is dead-lettered with an audit row. Audit reads never
  drain.
- **Code today.** Unchecked inserts at route create and update
  (`db/topology.rs:3279-3292`, `:3840-3853`; helper
  `db/queries/topology/operations_helpers.rs:7-31`). The drain takes 10
  events oldest first and returns on the first failure
  (`db/queries/topology/operations_mutations.rs:1126-1229`, head of line at
  `:1162-1171`). Audit reads drain
  (`db/queries/administration/audit_reads.rs:24`), and so do webhook claims
  (`db/queries/runtime/coordination_mutations.rs:974`).
- **Status.** confirmed.
- **Consequence.** A mutation can commit with no event, so no audit record
  and no delivery; one malformed event blocks every later event and fails
  audit reads.
- **Support.** `one_event_per_mutation`, `audit_exactly_once`,
  `pending_can_settle`, `read_changes_nothing`; counterexamples
  `UncheckedOutbox.mutation_without_event`, `HeadOfLine.blocked_forever`,
  `HeadOfLine.read_fails`; vectors `outbox/bad-event-does-not-block-queue`,
  `outbox/read-does-not-drain`, `outbox/malformed-dead-lettered`.
- **Kind.** correctness and lifetime.

### CTL-13 Audit records are written after commit and errors dropped

- **Requires.** Every audit record is written in the mutation's transaction
  or derived from its outbox event.
- **Code today.** Call sites log and drop an audit error after commit:
  `svc/indexer/mod.rs:2110`, `svc/service/oci_namespaces.rs:1121`, `:425`,
  `:622`, `:746`, `:942`,
  `svc/service/operations/runtime/coordination_mutations.rs:587`, `:747`,
  `svc/service/operations/identity/membership_mutations.rs:118`,
  `svc/service/operations/administration/configuration_mutations.rs:62`,
  `svc/service/operations/topology/placements_mutations.rs:671`,
  `svc/service/operations/tenancy/organizations_mutations.rs:87`, `:272`.
  Five more write the audit record in a separate transaction and propagate
  the error (`svc/gitwrite.rs:361`, `svc/config/mod.rs:404`, `:831`,
  `crates/hub/aos-hub-native/src/coreports.rs:1857`, `:1905`).
- **Status.** confirmed, except
  `svc/service/operations/runtime/coordination_mutations.rs:587`, which was
  read only as far as the opening of the `record_audit` call.
- **Consequence.** A mutation exists with no audit record and nothing
  retries.
- **Support.** `audit_exactly_once`, `call_audit_exactly_once`,
  `inline_call_audited`; counterexample
  `BestEffortAudit.record_lost_forever`; vector
  `outbox/inline-and-derived-audited-once`.
- **Kind.** correctness.

### CTL-15 Webhook POSTs are not bounded by the claim's lease

- **Requires.** One POST per claim, or a batch bounded by the lease:
  `batch * postTimeout + margin <= lease`, and a worker starts a POST only
  while `now + postTimeout + margin <= expires` on its own clock. The HTTP
  client enforces the POST deadline. The standard constants are lease 30,
  timeout 15, batch 1, margin 10, skew 5 seconds.
- **Code today.** The native binary claims up to 100 deliveries under one
  30 second lease (`crates/hub/aos-hub-native/src/webhook.rs:219`) and posts
  them one after another with a 15 second timeout (`:50`). The Worker claims
  one delivery with a 60 second lease
  (`crates/hub/aos-hub-worker/src/lib.rs:2725`) and its POST has no
  per-request timeout: the request is sent with method, redirect, headers,
  and body only, and the file has no abort signal or timeout
  (`crates/hub/aos-hub-worker/src/consoleports.rs:944-953`; gateway transport
  at `:1066`). The acknowledgement matches the row id and claim token
  (`db/queries/runtime/coordination_mutations.rs:1043`), so a late outcome is
  refused. `docs/engineering/hub/configuration.md:117-118` says Worker Cron
  claims a due batch; the Cron lists due ids and enqueues jobs
  (`crates/hub/aos-hub-worker/src/lib.rs:1846`, `:1879`).
- **Status.** confirmed.
- **Consequence.** The fenced acknowledgement keeps the row correct, but a
  POST can still be in flight when its claim expires, so another worker
  reclaims the row and the subscriber gets an avoidable duplicate. Delivery
  stays at least once by design.
- **Support.** `batch_fits`, `post_ends_before_reclaim`, `stale_ack_refused`;
  counterexample `unbounded_batch_overlaps`; vectors
  `webhook/posting-batch-of-100-invalid`, `webhook/posting-rule-standard`,
  `webhook/reclaim-refuses-stale-ack`.
- **Kind.** design change.

### CTL-16 The webhook signature covers the body only

- **Requires.** The signature is `HMAC-SHA-256` over the canonical delivery
  bytes: a version byte, the delivery identifier, a timestamp, and the body.
  The subscriber rejects a timestamp further than its tolerance from its own
  clock. The documented header is a subscriber contract, so the change is
  additive: the existing header stays unchanged, a timestamp header and a
  second signature header over the canonical bytes are sent beside it, and
  the old header is retired only after an announced overlap. The model does
  not fix the header names.
- **Code today.** The signature is over the body only
  (`crates/hub/aos-hub-model/src/webhook.rs:283-293`); the headers are
  `X-AOS-Event`, `X-AOS-Signature`, and `X-AOS-Delivery-ID`, and no
  timestamp header is sent. `docs/engineering/hub/configuration.md:86-89`
  documents this form to subscribers.
- **Status.** confirmed.
- **Consequence.** Anyone who captures one delivery can replay it to the
  subscriber at any later time and it verifies.
- **Support.** `replay_expires`, `retimed_replay_refused`,
  `encodeDelivery_injective`, `mac_collisionFree`,
  `bodyOnly_tag_is_no_delivery_tag`; counterexample
  `bodyOnly_replay_forever`; vectors `webhook/signature-replay`,
  `webhook/signed-bytes-cover-identity-timestamp-body`.
- **Kind.** design change.

### CTL-22 Outbox events are pruned by age alone, separately from their deliveries

- **Requires.** A materialized event is deleted, in one batch with its
  delivery rows, only when its count of open deliveries is zero and its
  retention has passed. The guard reads a counter on the event row, set by
  materialization and decremented by the transaction that records a delivery
  outcome, not the delivery table.
- **Code today.** The outbox sweep deletes materialized events by age alone
  (`db/retention_prune.rs:525-534`). Deliveries are pruned by a separate
  sweep, by status and age (`:500-509`). The delivery row's event reference
  has no foreign key (`db/schema.sql:701`), and the outbox table has no
  open-delivery counter (`db/schema.sql:872-894`).
- **Status.** confirmed. That pruning the outbox row also removes the
  deduplication anchor of operational events
  (`db/queries/webhooks/delivery_mutations.rs:437`) is reported.
- **Consequence.** An event can be deleted while one of its deliveries is
  still open, leaving a delivery row that cites no event, and delivery rows
  can outlive their event.
- **Support.** `delivery_has_event`, `prune_needs_terminal`,
  `openDeliveries_exact`, `prune_takes_only_its_rows`, `gone_has_audit`;
  counterexample `ageOnly_drops_open_delivery`; vectors
  `outbox/retention-open-delivery-refuses-prune`,
  `outbox/retention-prune-after-deliveries-and-age`.
- **Kind.** correctness.

### CTL-23 The outbox has no dead-letter or resolved state

- **Requires.** A dead letter records when and why it died, is kept
  unchanged until an operator resolves it, and is pruned 30 days after the
  resolve.
- **Code today.** The outbox row has only `materialized_at`
  (`db/schema.sql:885`); there is no dead-letter state, so there is nothing
  to resolve. The drainer's handling of a failing event is
  [CTL-12](#ctl-12-the-outbox-insert-is-unchecked-and-the-drainer-stops-at-the-first-failure).
- **Status.** confirmed.
- **Consequence.** Once dead-lettering exists, expiring dead letters by age
  would delete the only evidence of an event that was never delivered before
  anyone looked at it.
- **Support.** `dead_kept`, `prune_refused`, `dead_can_be_pruned`;
  counterexample `expiringDead_destroys_evidence`; vector
  `outbox/retention-dead-letter-kept-until-resolved`.
- **Kind.** design change.

### CTL-24 Fan-out goes to the webhooks subscribed when the drainer runs

- **Requires.** The receivers of an event are the subscriptions that covered
  it when it committed: scope a prefix of the event's scope, kinds empty or
  including the event's kind, and the event's sequence number inside the
  subscription's window. A subscription change takes effect at the next
  sequence number. Deleting a webhook is the exception and takes effect at
  once.
- **Code today.** One mutable row per webhook holds its event kinds and an
  active flag (`db/schema.sql:412-424`). The materializer lists the
  organization's webhooks when it runs and filters on active and subscribed
  (`db/queries/topology/operations_mutations.rs:1191-1192`). Scope matching
  is by exact organization, which is the depth-one case of the subtree rule.
- **Status.** confirmed.
- **Consequence.** The same commits and subscription changes give different
  receivers depending on when the drain happens: a webhook subscribed after
  an event committed can receive it, and one that unsubscribed after it
  committed can miss it.
- **Support.** `receivers_stable`, `fanout_definite`, `subscribed_receives`,
  `receiver_in_subtree`, `deleted_gets_nothing_later`; counterexample
  `drainTime_depends_on_drain_order`; vectors
  `outbox/matching-drain-order-independent`,
  `outbox/matching-subscribe-takes-effect-at-sequence`,
  `outbox/matching-scope-subtree`.
- **Kind.** correctness.

### CTL-25 Outbox events have no commit-ordered sequence number

- **Requires.** Every event commit and every subscription change takes the
  next number from one counter row that it locks, so numbers are issued in
  commit order.
- **Code today.** Event identities are text keys, not a counter
  (`db/schema.sql:873`), and the drainer orders events by `occurred_at,
  event_id` (`db/queries/topology/operations_mutations.rs:1141`).
- **Status.** confirmed.
- **Consequence.** Without commit-ordered numbers the sequence windows of
  [CTL-24](#ctl-24-fan-out-goes-to-the-webhooks-subscribed-when-the-drainer-runs)
  cannot be stated: a lower number could commit after a subscription change
  was stamped, and compacting the subscription log would not be safe.
- **Support.** `covers_from_since`, `closed_misses_future`,
  `subscription_can_be_removed`; vector
  `outbox/matching-change-closes-and-reopens`.
- **Kind.** design change.

## Quota and configuration

### CTL-18 Two count caps are check-then-act

- **Requires.** Every cap is charged inside the transaction that creates the
  thing: the charge is refused unless usage plus the amount is within the
  cap, in the statement that records the charge. A count is a meter with
  amount one.
- **Code today.** The registries-per-organization cap is check-then-act
  (`db/queries/registries/configuration_helpers.rs:174-177`), and so is the
  cap of 50 organizations per owner
  (`svc/service/operations/tenancy/organizations_helpers.rs:70-82`).
  `reserve_org_usage` is a compare-and-swap retried up to eight times
  (`db/queries/tenancy/organizations_mutations.rs:873-944`).
- **Status.** confirmed.
- **Consequence.** Two concurrent requests both pass the check and the count
  exceeds its cap.
- **Support.** `never_over_cap`, `conservation`, `pair_cannot_exceed`;
  counterexample `CheckThenAct.cap_exceeded`; vectors
  `quota/concurrent-pair-second-refused`, `quota/registry-count-cap`,
  `quota/owner-org-count-cap`.
- **Kind.** correctness.

### CTL-19 Change-set apply is separate statements and revert has no production caller

- **Requires.** A change-set is applied in one transaction that compares the
  object's version, writes the value, and appends the log entry. A revert is
  an ordinary change-set back to the old value at the version the reverted
  one left, and only the change-set that produced the current version can be
  reverted.
- **Code today.** Change-sets exist in `svc/config/mod.rs` (apply at `:385`,
  revert at `:456`), and apply is separate statements (`:395-414`). The
  production `change_membership` calls apply (`:750`), but the only callers
  of it, and of apply and revert, are tests.
- **Status.** confirmed.
- **Consequence.** If the path is put into service as it is, a crash between
  the statements leaves a value changed with no log entry for it.
- **Support.** `revert_is_a_change`, `revert_only_latest`,
  `revert_stale_refused`, `log_append_only`.
- **Kind.** design change.

## Method classification

### CTL-27 Classification is a test fixture, not a gate on serving

- **Requires.** A request is classified before it is served, and a method
  the table lacks is refused.
- **Code today.** The classification is a test fixture checked by a
  structural test; no use of it on the request path was seen.
- **Status.** reported. The service was not searched for a runtime use.
- **Consequence.** A method added to the API without a class is served with
  whatever guard its handler has.
- **Support.** `unclassified_refused`, `classify_sound`, `classify_of_mem`;
  vectors `method-class/call-unclassified-refused`,
  `method-class/unknown-method-unclassified`.
- **Kind.** design change.

### CTL-28 The classifier has no request-shape rule for some classes and no admission kind

- **Requires.** Every operation lifecycle method carries a key, a version,
  and a session field and no payload; the identity ceremony carries its
  secret and no payload; every field list is canonical. Each of the 32
  data-plane writes has an admission kind: it opens a session, writes within
  one (and carries a session field), compares a version (and carries a
  version field), or is addressed by content.
- **Code today.** The classifier's rules
  (`crates/hub/aos-hub-model/src/retained_control/classifier.rs:146-430`,
  `:436-680`) check exact request fields for two of the four lifecycle
  methods, and allow-list the 32 data-plane paths with no admission kind.
- **Status.** confirmed for the classifier. The handlers were not opened, so
  whether each field mapped to a version by its name is in fact compared is
  not known.
- **Consequence.** A data-plane write or lifecycle method can be added or
  changed with a request that cannot carry the guard its class relies on,
  and the classifier accepts it.
- **Support.** `quiet_names_only`, `bound_carries`, `table_checked`,
  `table_admissions`; vectors `method-class/data-plane-writes`,
  `method-class/lifecycle-replay-ceremony`.
- **Kind.** design change.

### CTL-29 No audit discipline is fixed per method class

- **Requires.** Every durable method commits through the outbox with the
  audit discipline of its class: inline for apply, operation lifecycle,
  maintenance replay, identity ceremony, and append-only event; derived for
  plan, data-plane write, and controller observation.
- **Code today.** No per-class discipline was found; the call sites of
  [CTL-13](#ctl-13-audit-records-are-written-after-commit-and-errors-dropped)
  write the audit record after commit.
- **Status.** reported. Nothing beyond the call sites of CTL-13 was opened.
- **Consequence.** Whether a durable call is audited, and when, depends on
  its handler and not on its class.
- **Support.** `call_has_event`, `call_audit_exactly_once`,
  `inline_call_audited`, `derived_call_pending_unaudited`,
  `audit_of_logged_call`, `call_can_be_audited`; vectors
  `method-class/call-apply-audited-inline`,
  `method-class/call-derived-pending-then-settled`.
- **Kind.** design change.

## Package assessments

### CTL-30 Assessment scan completion updates alerts without comparing revision

- **Requires.** Alert transitions written when an assessment scan completes
  compare the alert's expected `revision` in the committing batch, schedule
  updates compare `revision` against concurrent due-time advances, and
  inventory and idempotent scan admissions commit atomically without
  select-then-insert races (`Hub.Control.Assessment`).
- **Code today.** `Database::complete_assessment_scan`
  (`db/assessment.rs:738-957`) loads `assessment_alerts` before building its
  `checked_batch`, then emits unchecked `UPDATE assessment_alerts ... WHERE
  alert_id = ?` statements (`:840-854`, `:865-876`, `:942-947`) with no
  `AND revision = ?` predicate, whereas `Database::acknowledge_assessment_alert`
  (`db/assessment.rs:1197-1237`) guards its update with `AND revision = ?`
  and increments `revision`. Companion assessment mutations share the same
  shape: `Database::upsert_assessment_schedule` (`db/assessment.rs:1292-1373`)
  updates with `WHERE schedule_id = ?9` (`:1338-1357`) and omits
  `AND revision = ?`, racing with `Database::advance_assessment_schedule_due`
  (`:1469-1495`, guarded by `WHERE schedule_id = ?5 AND revision = ?6`), and
  both `Database::admit_assessment_inventory` (`:324-387`) and
  `Database::create_assessment_scan` (`:445-525`) perform a separate `SELECT`
  before `INSERT`.
- **Status.** confirmed.
- **Consequence.** A concurrent `acknowledge_assessment_alert` that commits
  between the scan's initial `SELECT` and its `checked_batch` has its
  acknowledgement or revision bump silently overwritten by the scan's alert
  reopen or resolution update; a concurrent `upsert_assessment_schedule` can
  overwrite `advance_assessment_schedule_due`; and concurrent inventory or
  idempotent scan admissions can race on their `SELECT`-then-`INSERT` paths.
- **Support.** `Hub.Control.Assessment`.
- **Kind.** correctness.

## Conforming

These parts of the code already do what the specification requires. All are
confirmed.

- The webhook retry delay and the limit of six attempts
  (`crates/hub/aos-hub-model/src/webhook.rs:301-306`, `:40`), fixed by
  `backoffSecs_eq` and the vector `webhook/backoff-schedule`.
- Method classification completeness (formerly `CTL-26`): both
  `crates/hub/aos-hub-api/contracts/hub-api-manifest-v1.json` and
  `crates/hub/aos-hub-model/tests/fixtures/retained-control-method-classification-v1.json`
  now contain 476 methods with 0 missing and 0 extra, and
  `IdentityService/ListMemberships` is classified as `read`.
- Package assessment invariants (`Hub.Control.Assessment`): sequential
  per-registry inventory revisions (`db/assessment.rs:324-387`) and scan
  admission idempotency per `(registry_id, idempotency_key)`
  (`db/assessment.rs:445-525`, modulo the select-then-insert races in
  [CTL-30](#ctl-30-assessment-scan-completion-updates-alerts-without-comparing-revision)),
  partial-coverage alert preservation (only `(subject_ref, profile)` pairs
  with `CoverageState::Complete` are auto-resolved, `db/assessment.rs:922-955`),
  schedule interval bounds of `300..=2_592_000` seconds
  (`db/assessment.rs:1309-1310`), and time-bounded disposition expiry and
  revocation (`db/assessment.rs:1503-1615`).
- The webhook cap of 100 per organization is a guarded insert under the
  organization row lock (`db/queries/webhooks/delivery_mutations.rs:132-158`),
  and upload bytes are charged in the batch that creates the upload
  (`db/oci_upload.rs:485-497`).
- A pending outbox event is never pruned: the sweep requires
  `materialized_at IS NOT NULL` (`db/retention_prune.rs:525-534`). The
  14 day retention of a materialized event is the operational retention the
  sweep uses (`db/retention_prune.rs:24`).
- An empty list of event kinds on a webhook means every kind
  (`db/schema.sql:418`).
- Deleting a webhook. The specification requires only that from the deletion
  on nothing is enqueued for the webhook, none of its deliveries is claimed,
  renewed, retried, or recorded delivered, and its identity is not given to
  another webhook (`deleted_webhook_inert`, `deleted_gets_nothing_later`).
  The code's hard delete with a cascade to the delivery rows
  (`db/queries/webhooks/delivery_mutations.rs:362-366`, `db/schema.sql:702`)
  satisfies it as long as webhook identifiers are never reused; they are
  random 53-bit values with no reservation row
  (`db/queries/webhooks/delivery_mutations.rs:109`), so reuse is improbable
  and not excluded. A deletion flag with later pruning also conforms and
  keeps the delivery history for the retention period.
