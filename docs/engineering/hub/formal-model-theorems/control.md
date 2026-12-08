# Formal model theorems: Control plane

This page is part of [What is proved](README.md), which explains how to
read it. It covers `Hub.Control`: how every durable management mutation of
the Hub is reviewed, applied once, and recorded. Its central claim is that a
reviewed plan takes effect at most once, exactly as reviewed, or not at all,
and that every committed call of a mutating API method leaves exactly one
audit record. Start reading the Lean from
[`Hub.Control`](../../../../formal/hub/Hub/Control.lean), whose opening comment
carries the area's module map and reading order.

Every protocol module also proves that its executable decision accepts
exactly the allowed steps, that a replay takes only protocol steps, that
every guard is backed, and that its invariant holds in every reachable
state. Those theorems are listed below only where they are the module's
headline.

## Modules

### Which protocol protects which method

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Control` | The root of the area: it imports every module below and its opening comment is the module map. | None; the root declares nothing. |
| `Hub.Control.Method` | The closed list of method classes (read, plan, apply, data-plane write, controller observation, operation lifecycle, maintenance replay, identity ceremony, append-only event), the protocol each class is bound to, and the request fields a method must carry for that protocol to be real. A method with no class is not served. | `bound_carries`: a bound row's request has every field kind its protocol needs. `read_inert`: a passing read is not durable and has no external effects. `apply_carries_no_intent`, `apply_fields`: a passing apply's request is plan id, hash, and key (plus a version for two named exceptions) and never a payload. `plan_guarded`: a passing plan carries a key and a version. `observation_fenced`: a passing observation is internal and carries lease, generation, and observation version. `apply_external_tracked`: an apply with external effects returns an operation or workflow. |
| `Hub.Control.MethodManifest` | What a table of rows must satisfy as a whole (no duplicate method, every plan paired with exactly one apply, counts per class) and how an implementation's own classification manifest is compared with the table. | `lookup_of_mem`: in a table without duplicates every row is found by its own service and method. `plan_has_apply`, `apply_has_plan`: every pair identity has exactly one plan and exactly one apply. `mem_missing`, `mem_extra`: what the comparison reports as missing and extra. `conforms_classified`, `conforms_known`: a conforming manifest states every row as the specification does and names only methods of the table. |
| `Hub.Control.MethodTable` | The specification's classification of the Hub API: one row for each of the 476 methods of the 37 services, generated from the API manifest, the implementation's classification fixture, and the request messages. Every rule is checked against every row when the file compiles. | `table_length`, `table_distinct`: 476 rows, none repeated. `table_checked`: every row passes the class rules and the protocol binding. `table_paired`: every plan has exactly one apply and conversely. `table_counts`: the number of methods in each class. `table_read_inert`, `table_durable_iff`: no read is durable and every other method is. `table_apply_no_intent`: no apply carries intent. `classify_sound`, `classify_of_mem`: lookup by name returns exactly the rows of the table. `list_memberships_read`: `IdentityService/ListMemberships` is classified as a read. |

### Plan and apply

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Control.Version` | The resource version token as the pair (incarnation, revision), create, update, and delete by compare-and-swap against it, and one permanent reservation per stable identity ever allocated. | `spent_never_current`: a replaced token is never a live row's token again. `stale_refused`: an update or delete naming a replaced token is refused. `recreate_changes_token`: after delete and create under one key the token differs. `create_identity_fresh`, `reserved_forever`: an identity is allocated once and its reservation is permanent. `incarnation_one_key`: no two live resources share a stable identity. |
| `Hub.Control.VersionSet` | The change set: several writes on distinct resources, each with the version it expects, committed by one checked transaction that applies all of them or none. | `current_applyAll`, `current_applyAll_other`: after a set each named resource is at its own write's outcome and no other key changed. `member_refused_all`, `stale_member_refuses_all`: one write that does not fit refuses the whole set. `overlap_one_winner`, `overlap_loser_refused_forever`: of two sets from the same versions that share a resource, the second is refused, and stays refused when its shared write is an update or delete. `applyAll_star`: an accepted set is a run of single allowed writes. |
| `Hub.Control.Plan` | The plan table and its steps: plan (idempotent by request key), reserve, commit, expire, and prune over a change set, with the actor, the actor's incarnation, an expiry, and a confirmation hash bound into the plan. Commit is one transaction for every kind of plan. | `plan_retry_no_effect`, `commit_retry_no_effect`: a repeated plan request or commit changes nothing. `transcript_state`: the replay that also returns each step's answer reaches the same state as the plain replay. `Timing.standard_valid`: the deployed constants satisfy the inequalities. |
| `Hub.Control.PlanInvariant` | The invariant every plan step keeps and the guarantee a reviewer relies on, for every interleaving of clients, reapers, and permission changes, with arbitrary clocks and a crash between any two steps. | `store_changes_only_as_planned`: resources change only by a reserved plan's stored change set, in the step that records it applied. `applied_at_most_once`, `one_key_per_plan`, `other_key_refused`: one effect and one apply key per plan. `commit_is_what_was_reviewed`: given a collision-free digest, the committed change is the one whose hash was confirmed. `applied_has_effect`, `open_plan_has_no_effect`: a plan is applied exactly when its effect exists. `commit_applies_every_change`, `moved_member_refuses_commit`: all resources of the set or none. `racing_plans_one_winner`: two plans that share a resource have one winner. `expired_never_applies`, `stale_commit_refused`. `plan_retry_returns_original`, `commit_retry_reads_result`: retries read the stored answer. |
| `Hub.Control.Canonical` | The exact bytes the confirmation hash and the webhook signature cover: a versioned, self-delimiting encoding of a plan and of a delivery (delivery id, timestamp, body). The hash and the MAC stay parameters. | `encodePlan_injective`: two different plans never share canonical bytes. `digest_collisionFree`: a hash that is collision-free on bytes gives a confirmation digest that is collision-free on plans. `encodeDelivery_injective`, `mac_collisionFree`: the same for signed deliveries. `bodyOnly_tag_is_no_delivery_tag`: a body-only tag is a valid tag of no delivery in this format, so both signatures can be sent during a migration. |

### Work after the transaction

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Control.Operation` | Topology operations (and pin-resolution jobs) as durable jobs of `Hub.Job` bound to one generation of their target, with child actions fenced by the operation's claim, boundary activation that waits for its pin jobs, and cancel and retry keyed by (operation, idempotency key). | `child_by_current_claim`: an accepted child action is by the current claim of a running operation at the target's current generation. `reclaim_fences_children`, `settled_refuses_children`, `advance_fences_children`: a superseded controller, a settled operation, and a stale operation cannot act. `children_by_rising_claims`: recorded actions are ordered by claim. `acted_after_prerequisites`: an operation acts only after every prerequisite succeeded. `mutation_key_once`, `second_retry_refused`: cancel and retry are once per key and a failed operation has one successor. `work_cannot_submit_or_abandon`: a controller step can neither create nor cancel an operation. |
| `Hub.Control.Revision` | The shape shared by every head-plus-immutable-revisions resource (credential generation, route configuration, gateway, endpoint, scope grant, placement policy, network policy): stage, publish, observe, enable, attach, revoke, prune, and permanent URL reservations. | `check_sound`, `check_complete`: the decision accepts exactly the allowed steps. `guards_backed`: every guard is a row predicate, a unique key, or the composite foreign key. The properties are proved in the next module. |
| `Hub.Control.RevisionInvariant` | The invariant of the revisioned resource and what each kind gets from it. | `head_is_published`, `published_not_beyond_head`: the head names a published revision and nothing newer is published. `publish_moves_head`: a publish moves the head, increments the version, and erases the observation together. `rotation_coexists`: publishing leaves the previous head published. `dependents_published`, `referenced_not_removable`, `head_not_removable`: a referenced revision and the head can be neither revoked nor pruned. `enabled_route_has_pin`: an enabled resource that needs a pin holds one on a published revision. `observation_of_head`, `effective_means_ready`. `content_immutable`, `url_owner_forever`. |

### Record and announce

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Control.Outbox` | The transactional outbox: a mutation inserts its event in its own checked transaction, the audit record is written inline or derived when the event is settled, each event is settled once by compare-and-swap on its own row, a bad event is dead-lettered, and reads never drain. | `Timing.standard_valid`: the deployed attempt limit satisfies its inequality. `check_sound`, `check_complete`, `guards_backed`. The guarantees are proved in the next module. |
| `Hub.Control.OutboxInvariant` | The outbox invariant and its guarantee: every committed mutation has exactly one event and exactly one audit record, and every event is materialized exactly once. | `one_event_per_mutation`. `audit_at_most_once`, `audit_exactly_once`: no mutation has two audit records, and an inline or settled one has exactly one. `pending_derived_unaudited`: a derived record does not exist before its event settles. `deliveries_once`, `delivery_of_materialized`: one delivery row per (webhook, event), only for materialized events. `settled_refuses_drain`, `settled_final`. `read_changes_nothing`: an audit read writes nothing. |
| `Hub.Control.AuditComplete` | The method table joined to the outbox: a request is classified before it is served, every durable method commits through the outbox with the discipline of its class, and the call log records which method each mutation was. | `unclassified_refused`: a call of a method the table lacks is refused. `read_call_inert`: a call of a read changes no state. `calls_match_mutations`, `call_has_event`: logged calls and committed mutations correspond one to one, each with one event. `call_audit_exactly_once`, `inline_call_audited`: a logged call that is inline or settled has exactly one audit record. `audit_of_logged_call`: every audit record is of a logged call of a non-read method. `outbox_run_lifts`: every outbox run is a run of this system that loses no call. |
| `Hub.Control.Subscription` | Which webhooks receive an event, as a pure function: the subscription's scope is a prefix of the event's, its kinds are empty or include the event's, and the event's sequence number lies in the subscription's window. Also the subscription log, whose changes are stamped with the next sequence number. | `covers_iff`, `mem_receivers`: the matching rule, exactly. `receiver_in_subtree`, `outside_subtree_misses`, `sibling_misses`, `child_misses_parent`: a subscription hears its own subtree and nothing else. `ancestor_receives`: an ancestor subscription receives what a descendant one does. `receivers_distinct`: no webhook is listed twice. `deleted_receives_nothing`: a deleted webhook is never a live receiver. |
| `Hub.Control.SubscriptionInvariant` | The invariant of the subscription log and what the sequence stamps buy: the receivers of an event are fixed when it commits. | `receivers_stable`: in every later state in which a committed event is still unsettled, its receivers are those computed when it committed. `fanout_definite`: the drainer inserts exactly those receivers less the webhooks deleted since. `subscribed_receives`: closing, changing, or compacting a subscription does not take a committed event away from it. `deleted_gets_nothing_later`: every materialization after a webhook's deletion omits it. `definite_ignores_drain_order`: the two runs of the counterexample give the same receivers under this rule. |
| `Hub.Control.OutboxRetention` | When an outbox event and its delivery rows may be deleted: a materialized event with no open delivery after its retention, a dead letter only after an operator resolved it, a pending event never. Holds the protocol, its decision procedure, and the three weaker rules it rejects. | `Timing.standard_valid`: the deployed retentions satisfy the inequalities. `materializeFor_distinct`: the receivers that subscription matching gives satisfy the materialize guard. `check_sound`, `check_complete`, `guards_backed`. |
| `Hub.Control.OutboxRetentionInvariant` | The retention invariant and its guarantee: pruning never deletes anything still needed, and everything that is not needed can be pruned. | `delivery_has_event`: every delivery row's event row exists and is materialized. `openDeliveries_exact`: the counter on the event row equals the number of its open delivery rows. `prune_needs_terminal`, `prune_respects_retention`, `prune_takes_only_its_rows`. `gone_has_audit`: every committed mutation whose event row is gone has its audit record. `audit_exactly_once`: exactly-once survives pruning. `prune_refused`: a pending event and an unresolved dead letter are not prunable at any clock reading. `dead_kept`: a dead letter is kept unchanged through every run without a resolve. |
| `Hub.Control.Webhook` | The delivery row as a durable job keyed by (webhook, event), the retry delay, the rule for when a worker may start a POST, what the signature covers, and webhook deletion. | `backoffSecs_eq`, `backoffSecs_eq_job`, `total_wait`: the delay is the minimum of ten seconds doubled per attempt and one hour, equals the job protocol's, and the waits before the sixth and last attempt sum to 620 seconds. `batch_fits`, `post_ends_before_reclaim`: under the posting rule every POST ends before any worker within the skew bound can reclaim the row. `replay_expires`, `retimed_replay_refused`, `bodyOnly_replay_forever`: a timestamped signature bounds replay to the tolerance and a body-only one verifies forever. `one_row_per_pair`, `delivered_was_posted`, `stale_ack_refused`. `deleted_webhook_inert`, `deleted_forever`. `work_cannot_bypass`: a worker step cannot create a delivery, record it delivered without the POST, or terminate it. |
| `Hub.Control.Audit` | The audit log after a record is written: append-only, records may cite earlier records, and a record is pruned by age only while no retained record cites it. | `record_unchanged`: a record is in the log exactly as written until it is deleted. `cites_older`, `citations_intact`: a citation points at an existing, older record. `cited_not_prunable`: a cited record cannot be pruned. `prune_respects_retention`: a record is pruned only after its retention. |

### Limits, assessments, and change history

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Control.Quota` | Every cap (stored bytes, registries per organization, organizations per owner, webhooks per organization) as one mechanism: a meter with a usage row and a cap, charged in the transaction of the write with the cap in the statement's guard, plus reservations, release, and reaping. | `conservation`: a meter's usage equals the sum of its live charges. `never_over_cap`: a capped meter never exceeds its cap. `pair_cannot_exceed`: of two charges that do not fit together the second is refused. `released_once`: a charge is released once and returns exactly its amount. `commit_keeps_usage`: committing a reservation changes no usage. |
| `Hub.Control.Config` | Configuration change-sets applied in one transaction, and revert as an ordinary change-set back to the old value at the version the reverted one left. | `revert_is_a_change`, `revert_restores`, `revert_of_revert_restores`: a revert is an ordinary change that restores the old value. `revert_only_latest`, `revert_stale_refused`: only the change-set that produced the current version can be reverted. `exempt_not_revertible`. `log_append_only`. |
| `Hub.Control.Assessment` | Package assessment inventories, scans (`queued`, `running`, `completed`, `failed`, `cancelled`), assessment heads, alert lifecycle (`open`, `acknowledged`, `resolved`), recurring schedules (`300..=2592000` seconds), and time-bounded security dispositions, with 15 backed SQL guards and 6 necessity counterexamples. | `inventory_revision_monotonic`: new digests strictly increment revision and replays are idempotent. `scan_idempotent_per_registry_key`, `scan_terminal_final`, `heads_only_from_completed_scans`. `partial_coverage_never_resolves_alert`, `active_disposition_resolves_alert`, `expired_or_revoked_disposition_inactive`, `acknowledge_refused_when_resolved_or_stale`, `schedule_interval_and_rev_preserved`. Exits: `scan_can_terminate`, `alert_can_resolve`, `disposition_can_revoke`, `schedule_can_delete`. |

### Why each rule is there

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Control.Counterexample` | Ten independent weaker designs, each the smallest model with one rule dropped and a concrete run that reaches the failure the rule prevents. See [Counterexamples](#counterexamples). | `RevisionOnly.replacement_accepts_old_plan`, `SplitApply.reserved_forever_after_crash`, `DoubleApply.same_key_applies_twice`, `StartTimeLease.stale_write_lands_last`, `UncheckedPublish.published_but_not_head`, `UncheckedPin.enabled_without_pin`, `UncheckedOutbox.mutation_without_event`, `HeadOfLine.blocked_forever`, `BestEffortAudit.record_lost_forever`, `CheckThenAct.cap_exceeded`: one failing run per weaker design. |
| `Hub.Control.CounterexampleRetry` | Why a retry creates a successor operation and does not reopen the failed row in place. | `InPlace.reopened_stale_never_acts`, `InPlace.reopen_after_advance_is_stale`: a failed row reopened after its target moved never performs an action. `retry_binds_current_generation`: the successor a retry creates is bound to the target's current generation. |

## Composition and refinement

The control plane has no single composite machine. Each protocol module has
its own state, and the links between them that are theorems are the ones in
the table below. Three joins are stated in prose only: the outbox machines
(`Hub.Control.Outbox`, `Hub.Control.OutboxRetention`, and
`Hub.Control.Subscription` each keep a separate state and no theorem covers
a joint run), the effect record of a plan commit standing for the outbox
event of that mutation, and the delivery rows inserted by a materialization
being the rows `Hub.Control.Webhook` works on.

| Theorem | Module | Statement |
| --- | --- | --- |
| `store_steps`, `store_run` | `Hub.Control.PlanInvariant` | Every run of the plan protocol changes the resource table only by single allowed writes of `Hub.Control.Version`, so every theorem about the version table holds along a plan run. |
| `applyAll_star`, `applyAll_inv` | `Hub.Control.VersionSet` | An accepted change set is a run of single allowed writes and keeps the version table's invariant. |
| `outbox_step_lifts`, `outbox_run_lifts` | `Hub.Control.AuditComplete` | Every step and every run of the outbox is a run of the audit-completeness system that reaches the same outbox state and loses no logged call. |
| `materializeFor_distinct` | `Hub.Control.OutboxRetention` | The materialize step built from the live receivers of subscription matching has no duplicate receiver, so it is allowed whenever the event is pending. |
| `backoffSecs_eq_job` | `Hub.Control.Webhook` | The webhook retry delay is the job protocol's backoff under the webhook constants. |
| `digest_collisionFree`, `mac_collisionFree` | `Hub.Control.Canonical` | A hash and a keyed tag that are collision-free on bytes discharge the collision hypotheses of the plan's as-reviewed theorem and the webhook's retimed-replay theorem. |
| `table_checked`, `table_paired` | `Hub.Control.MethodTable` | The concrete table satisfies the per-row rules of `Hub.Control.Method` and the whole-table rules of `Hub.Control.MethodManifest`. |

## Exits

Every exit in this area is a reachability theorem with no fairness or clock
hypothesis: from the stated state some run of allowed steps reaches the
goal.

| Theorem | Module | Statement |
| --- | --- | --- |
| `plan_can_apply` | `Hub.Control.PlanInvariant` | Exit. A planned plan whose actor is still permitted and whose change set still fits can be reserved and committed. |
| `open_plan_can_expire` | `Hub.Control.PlanInvariant` | Exit. A planned or reserved plan can be recorded expired by a reaper, with no client's cooperation. |
| `terminal_plan_can_be_pruned`, `plan_can_be_removed` | `Hub.Control.PlanInvariant` | Exit. From every reachable state every plan row can be removed: it expires if open and is pruned once terminal. |
| `can_cancel` | `Hub.Control.Operation` | Exit. Any operation that is not terminal can be cancelled in one step under an unused key. |
| `claimable_can_succeed` | `Hub.Control.Operation` | Exit. An operation that may be claimed can be claimed and completed by any controller. |
| `running_can_exit` | `Hub.Control.Operation` | Exit. A running operation whose controller is gone reaches a terminal state without an operator: it is reclaimed and completed, or recorded failed when its claims have run out. This covers a pin job left running by a dead worker. |
| `terminal_can_be_pruned` | `Hub.Control.Operation` | Exit. A terminal operation can be pruned after its retention. |
| `staged_can_publish` | `Hub.Control.RevisionInvariant` | Exit. A building revision newer than the head can be published. |
| `unreferenced_can_be_pruned`, `building_can_be_removed` | `Hub.Control.RevisionInvariant` | Exit. A superseded revision with no dependents can be pruned, and an abandoned build can be failed and then removed. |
| `dependent_can_detach`, `route_can_release_pin` | `Hub.Control.RevisionInvariant` | Exit. Every dependent can detach, and an enabled route can release its pin by being disabled. |
| `pending_can_settle` | `Hub.Control.OutboxInvariant` | Exit. Every pending event can be settled, by a drain or by dead-lettering, whatever else is in the queue. |
| `call_can_be_audited` | `Hub.Control.AuditComplete` | Exit. From every reachable state every logged call can reach a state in which it has exactly one audit record. |
| `can_drain` | `Hub.Control.SubscriptionInvariant` | Exit. Every unsettled event can be settled, leaving the subscription log as it is. |
| `closed_can_be_removed`, `subscription_can_be_removed` | `Hub.Control.SubscriptionInvariant` | Exit. Every row of the subscription log can be closed and then compacted away. |
| `materialized_can_be_pruned` | `Hub.Control.OutboxRetentionInvariant` | Exit. A materialized event's open deliveries can each be brought to an outcome, after which the event and its delivery rows are pruned. |
| `dead_can_be_pruned` | `Hub.Control.OutboxRetentionInvariant` | Exit. A dead letter can be resolved and then pruned. |
| `pending_can_be_pruned` | `Hub.Control.OutboxRetentionInvariant` | Exit. A pending event can be materialized and then pruned, whatever receivers subscription matching gives it, so no event row is kept forever by the protocol. |
| `claimable_can_deliver` | `Hub.Control.Webhook` | Exit. A claimable delivery of an active webhook can be claimed, POSTed, and recorded delivered. |
| `claimed_can_exit` | `Hub.Control.Webhook` | Exit. A delivery claimed by a worker that is gone reaches a terminal state: redelivered, recorded failed when its claims have run out, or terminated when its webhook is deleted. |
| `deleted_delivery_can_terminate` | `Hub.Control.Webhook` | Exit. Every remaining delivery of a deleted webhook can be terminated. |
| `uncited_old_can_be_pruned` | `Hub.Control.Audit` | Exit. An audit record past its retention that no retained record cites can be pruned. |
| `reservation_can_be_reaped`, `charge_can_be_released` | `Hub.Control.Quota` | Exit. An expired reservation can be reaped and every charge can be released, returning its amount. |

## Counterexamples

| Theorem | Module | Statement |
| --- | --- | --- |
| `RevisionOnly.replacement_accepts_old_plan` | `Hub.Control.Counterexample` | The version token is the revision number alone. A plan computed for a deleted resource is accepted against the resource created in its place. `RevisionOnly.incarnation_refuses_old_plan` shows the same write refused with the incarnation in the token. |
| `SplitApply.crashed_reachable`, `SplitApply.reserved_forever_after_crash` | `Hub.Control.Counterexample` | The change commits in one transaction and the plan is marked applied in a second. A crash between them leaves the change committed and the plan reserved in every later state, and the retry cannot learn the outcome. |
| `DoubleApply.same_key_applies_twice` | `Hub.Control.Counterexample` | Reservation is re-entrant and the mutation is outside the status compare-and-swap. Two requests with one key both mutate. |
| `StartTimeLease.stale_write_lands_last` | `Hub.Control.Counterexample` | The operation lease is a start time with no renewal and child writes carry no claim. A superseded controller's write lands after the new controller's. |
| `UncheckedPublish.published_but_not_head` | `Hub.Control.Counterexample` | Publish and the head move are one unchecked batch. A revision is published while the head stays elsewhere. |
| `UncheckedPin.enabled_without_pin` | `Hub.Control.Counterexample` | The pin insert's zero-row result is not checked. A route is enabled holding no pin. |
| `UncheckedOutbox.mutation_without_event` | `Hub.Control.Counterexample` | The outbox insert's result is not checked. A mutation commits with no event, so it gets no audit record and no delivery. |
| `HeadOfLine.blocked_forever`, `HeadOfLine.read_fails` | `Hub.Control.Counterexample` | The drainer works oldest first and stops at the first failure, and audit reads drain. One malformed event blocks every later event in every later state, and audit reads fail. |
| `BestEffortAudit.record_lost_forever` | `Hub.Control.Counterexample` | The audit record is written after commit and its error is logged and dropped. The mutation exists with fewer audit records than mutations in every later state. |
| `CheckThenAct.cap_exceeded` | `Hub.Control.Counterexample` | The cap is read in one statement and the row inserted in another. Two concurrent requests both pass and usage exceeds the cap. |
| `InPlace.reopened_stale_never_acts`, `InPlace.reopen_after_advance_is_stale` | `Hub.Control.CounterexampleRetry` | Retry reopens the failed operation row in place and keeps the generation it was created for. After the target moved, the reopened operation is stale at once and every action it attempts is refused on every claim. |
| `ageOnly_drops_open_delivery` | `Hub.Control.OutboxRetention` | A materialized event is pruned by age alone. An event with an open delivery is deleted; with the batch delete the open row goes with it, and without it the row cites no event. |
| `pendingByAge_loses_audit`, `lost_forever` | `Hub.Control.OutboxRetention` | Any event is pruned by age. A committed mutation with a derived audit record loses its pending event and has no audit record in every later state, under every pruning rule. |
| `expiringDead_destroys_evidence` | `Hub.Control.OutboxRetention` | Dead letters expire by age. A dead letter is deleted in a run with no resolve step. |
| `drainTime_depends_on_drain_order` | `Hub.Control.SubscriptionInvariant` | Fan-out goes to the subscriptions open when the drainer runs. The same commits and subscription changes give different receivers depending on when the drain happens. |
| `unbounded_batch_overlaps` | `Hub.Control.Webhook` | A worker claims 100 rows under one 30 second lease with a 15 second POST timeout. After two slow subscribers the third POST starts exactly when the claim expires, so the posting rule refuses it and a second worker with an identical clock may reclaim the row and POST it too. |
| `bodyOnly_replay_forever` | `Hub.Control.Webhook` | The signature covers the body alone. A captured delivery verifies at every later time. |
| `separator_join_collides` | `Hub.Control.Canonical` | Fields are joined with a separator. Two different field lists have the same bytes, so two different plans could share a confirmation hash. |
