# Formal model theorems: Runtime

This page is part of [What is proved](README.md), which explains how to
read it. It covers `Hub.Runtime`: how the Hub's processes are deployed and
how they talk to each other across the boundary between the native service,
the edge Worker, the egress gateway, and the object stores. Its central
claims are that a deployment with several processes serves only when every
exclusion mechanism is decided by durable state compared in the protected
write, that a Worker's result is evidence which native commits at most once
against current fences, and that the shared edge cache never holds or serves
a private response. Start reading the Lean from
[`Hub.Runtime`](../../../../formal/hub/Hub/Runtime.lean), whose opening
comment carries the area's module map.

The area has no single composite machine. Each protocol module is its own
transition system. Where one module restates or extends another, a theorem
ties the two: the tables below name `nonce_run` (ingress and egress tables
are runs of the `Nonce` protocol of `Hub.Iam.Artifacts`), `guard_run` (a
cross-boundary mutation is a run of the per-key guard of `Hub.Effect`),
`project_run` (the versioned loop projects onto the loop of
`Hub.Runtime.Loops`), `base_run` and `lift` (the
runtime restore machine contains `Hub.Lifecycle.Restore`),
`pair_is_negotiation` and `validate_is_parse` (startup pairing and plan
validation are instances of `Hub.Lifecycle.Versions`), and
`derived_specified` and `derived_surveyed` (both mechanism tables of
`Hub.Runtime.Topology` are derivations from declared evidence).

## Modules

### Deployment and mechanisms

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Runtime` | The area root: imports every module of the area and carries the module map. | None; it declares nothing. |
| `Hub.Runtime.Topology` | The four deployment modes (`native`, `replicated`, `workerOnly`, `hybrid`), the fixed set of coordination mechanisms with a role and a strength each, and the admissibility rule startup evaluates: an exclusion mechanism in play must be present, and fenced wherever several processes act. `Build.specified` is the required classification and `Build.reported` the surveyed one. | `admissible_multi_fenced`: in an admissible deployment with several processes every in-play exclusion mechanism is fenced. `start_ok_iff`, `offenders_nil_iff`: startup proceeds exactly when no mechanism offends. `specified_admits`, `specified_refuses_shared_local_files`, `specified_refuses_hybrid_sqlite`: the specified build is admissible in all four modes and unsupported shapes are refused. `reported_native_admissible`, `reported_replicated_postgres_offenders`, `reported_hybrid_offenders`, `reported_worker_only_offenders`: where the surveyed build may run and what offends elsewhere. `durable_serial`, `exclusion_transfers`: a guard decided by the durable store serializes any number of processes, whatever their private memory holds. |
| `Hub.Runtime.Evidence` | What a build must declare for a mechanism to count as fenced: presence, durable state, the guards of the protected transaction with what backs each (`Hub.Sql.GuardDecl`), and whether the protected write carries the token. `classify` derives the strength, and `Build.derived` turns a manifest into the table `Hub.Runtime.Topology` evaluates. | `classify_fenced_iff`: fenced exactly when present, durable, guarded, every guard backed, and the write carries the token. `observed_not_fenced`, `tokenless_not_fenced`, `unguarded_not_fenced`: each missing piece alone prevents it. `derived_specified`, `derived_surveyed`: the two manifests derive exactly the specified and the reported tables. `surveyed_offenders`: the offending mechanisms per mode follow from the surveyed evidence. `serving_backed`, `derived_start_refuses`: a serving process presents backed evidence, and an unbacked guard is refused at startup. `dropping_token_refused`: removing the token from one protected write makes hybrid inadmissible. |

### Startup and negotiation

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Runtime.Startup` | Native startup as a transition system: the configuration check (`Topology.start`), opening the database, pairing with the Worker in hybrid mode (protocol version, required capabilities, console asset bundle), then listening. A crash returns to the beginning. | `pair_ready_iff`: pairing succeeds exactly when the peer answered, speaks the protocol, advertises every needed capability, and serves the needed bundle. `serving_admissible`, `serving_hybrid_paired`: a serving process passed the configuration check and, in hybrid, verified its peer. `refused_stays_down`: a refused configuration never serves without a restart. |
| `Hub.Runtime.Negotiation` | Startup pairing and storage work plans as instances of `Hub.Lifecycle.Versions`: the adverts of both sides, the version and capabilities each plan is issued at (`issue`), execution under the plan's own version, and rollouts. | `pair_is_negotiation`: readiness succeeds exactly when version negotiation agrees. `issue_in_intersection`, `issue_complete`: a plan is issued at a version both sides speak, and is issued whenever one exists and the executor is capable. `batch_needs_capability`, `delete_needs_capability`, `other_operations_unaffected`: two operations need capabilities of their own. `validate_is_parse`, `executes_own_version`: the executor reads a plan only under the version it carries. `rollout_never_misread`, `rollout_inflight_readable`: across any admitted rollout no plan is executed under another version. `redeployed_executor_refuses`, `stale_pairing_issues_nothing`: a Worker redeployed after pairing fails closed. |

### Ingress and egress

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Runtime.Ingress` | The signed hybrid ingress envelope: what the edge strips and signs (`forward`), what the origin validates (`Valid`), the context it takes from the envelope, and single acceptance of mutating requests through a nonce table that is the `Nonce` protocol of `Hub.Iam.Artifacts` with a window of lifetime plus skew. | `direct_refused`, `forged_refused`: no envelope, or one from an untrusted signer, never passes. `bound_to_request`, `cross_use_refused`: an envelope admits exactly the method, path, and body it names. `context_signed`, `claims_ignored`: authority and client address come from the envelope alone. `forward_strips`, `forward_accepted`: the edge discards client-supplied evidence and the origin accepts what its edge forwards. `mutation_once`, `replayed_mutation_refused`: no mutating envelope is accepted twice, on any replica, before or after pruning. `nonce_run`: the table is a run of the shared nonce protocol. |
| `Hub.Runtime.Egress` | The egress gateway: verify, admit the nonce with one insert into a table shared by every replica, send only after the insert committed, and forget a row only once it is expired by more than the skew bound. | `upstream_once`: no request reaches the upstream twice, across replicas, restarts, and pruning. `sent_was_admitted`: every upstream call followed a committed admission. `readmission_refused`: an admitted request is never admitted again, pruned or not. `crash_sends_nothing`: a crash sends nothing and frees no nonce. |
| `Hub.Runtime.EgressRules` | The gateway with its skew margin as a switch (`Rules`), so the specified deletion and the deletion at the replica's own clock can be replayed over the same steps. | `specified_apply`, `runUnder_specified`: with the rule kept, the switched gateway is the gateway. `prune_keeps_within_margin`, `prune_removes_only_expired_everywhere`: the specified deletion removes only rows every replica within the skew bound already refuses. `specified_run_refuses_second`: the replayed run under the specified rule sends once. |

### Storage work

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Runtime.WorkPlan` | The Worker's side of a storage work plan: the closed operation set, the plan's fencing fields, executor validation in a fixed order (`validate`), the access a valid plan grants, the reply bound, the retry rule, and the conditional delete the executor issues. | `validate_ok_iff`, `validate_sound`: a plan is accepted exactly when no check fails, and what acceptance guarantees. `validate_access`, `access_as_issued`: the executor opens exactly the access the plan names. `key_exact`, `traversal_refused`: the key is the frozen prefix followed by the selector's plain names. `reply_bounded`, `transfer_bounded`: an oversized result is a typed error, never a truncation or the source. `mutation_never_resent`, `retry_bounded`: a mutation is sent once and a read is retried a bounded number of times. `delete_spares_other`, `delete_removes_reviewed`: a delete removes only the reviewed object however often it is tried. |
| `Hub.Runtime.Result` | Native's decision on a Worker's result: the outstanding plan, the echoed identity, the current fences (placement, binding, snapshot, authority generation, job claim), expiry on native's clock, the exact cursor, and deterministic pages. | `accepted_exact`: a committed result named the outstanding plan, echoed its identity, and arrived while its fences were current. `stale_refused`, `substituted_refused`, `expired_refused`, `replay_refused`: each other result is refused. `committed_once`: no plan's result is committed twice. `complete_is_whole`, `observed_in_order`: complete work covers every target in order. `page_deterministic`, `pages_assemble`: a retried read returns the same page and any paging assembles to the same snapshot. |
| `Hub.Runtime.Mutation` | A mutation across the boundary: one durable operation identifier per mutation, the per-key guard of `Hub.Effect` under that identifier, and native's single commit in the transaction that makes the operation terminal. A database restore is excluded here. | `effect_once`: each operation is dispatched to the provider at most once however often it is sent or reissued. `commit_once`, `commit_has_receipt`, `committed_refuses_commit`: native commits once, on a receipt. `resend_is_replay`, `replay_changes_nothing`: a resend is answered from the receipt and changes no state. `guard_run`: every run is a run of the guard. |

### Loops and queue executions

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Runtime.Loops` | Background loop items and Worker queue executions as rows of `Hub.Job`: the claim is one statement, the item's effect commits in the transaction that completes the row under its claim number, the execution record exists before any message, and follow-ups are inserted by the parent's completing transaction. | `serial_execution`: with any number of workers the domain is the completed items' bodies applied one at a time, in completion order. `applied_once`, `applied_terminal`: an effect is applied once, with the row's terminal record. `redelivery_after_done_refused`, `delivery_without_record_refused`: a late or recordless delivery claims nothing, with no clock assumption. `takeover_fences_completion`, `finish_once`: a taken-over owner commits nothing and follow-ups are inserted at most once. `pruned_after_last_delivery`: under the queue timing, a pruned row has no message left. |
| `Hub.Runtime.LoopRollout` | The same loop with each worker running a binary of some version and a body per version: a process stopped in the middle of an iteration, and two versions offered the same items during a rolling deploy. | `project_run`: the versioned loop projects onto the unversioned loop, step for step. `one_version_per_item`, `mixed_versions_serial`: an item has one committed effect, wholly under one version. `claim_decides_version`: the committed effect is the body of the current owner's version. `superseded_version_refused`, `returning_owner_refused`: after a reclaim the previous owner's completion is refused. `shutdown_changes_nothing`, `unfinished_item_has_no_effect`: a shutdown is a crash and leaves no partial effect. |

### Placement

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Runtime.Placement` | The scan that makes a placement complete and keeps it so: status, the provider's store, presence rows as verified evidence, scan operations as `Hub.Job` rows whose claim number fences every evidence write, guarded copies, and immutable-first replication order. Its drain is a bare transition and its provider loses nothing. | `complete_serves_live`: a placement marked complete physically holds every live object with the catalogued hash and size. `last_copy_kept`, `remove_needs_other_copies`, `complete_never_evicts_live`: removal and eviction keep a copy elsewhere. `copy_keeps_content`: a guarded copy cannot change the bytes under a key that holds its catalogued object. `takeover_refuses_late_writes`, `evidence_needs_claim`: a superseded scan writes nothing. `order_immutables_first`: immutable objects are copied before the pointers that name them. |
| `Hub.Runtime.Drain` | What takes copies away and puts them back: the placement policy, controller operations as `Hub.Job` rows, presence rows that are fresh only within the durability window, a provider that loses objects under two stated assumptions, repair, drain, and delete. | `live_object_has_verified_copy`: in every reachable state each live object is physically held, with its row, by a placement in service. `drain_needs_fresh_copies`: a placement leaves service only when every live object is freshly verified elsewhere in service. `delete_only_after_drain`, `serving_copy_not_evicted`: there is no delete of, or eviction from, an in-service placement. `policy_change_removes_nothing`, `copy_only_adds`, `refute_spares_good_copy`: the other steps cannot take a witness away. `takeover_refuses_late_steps`: a superseded controller's fenced steps are refused. |
| `Hub.Runtime.DrainRules` | The drain guard with its freshness rule as a switch (`Rules`), and the run the weaker guard permits when it accepts any presence row. | `specified_check`: with the rule kept, the switched check accepts exactly the allowed steps. |
| `Hub.Runtime.DrainLiveness` | That the strict guard of `Hub.Runtime.Drain` never refuses forever: a worker can always come to own a fresh controller operation, repair an object, and drain and delete a placement the policy has dropped. | `controller_can_start`: from any state a worker can submit and claim a fresh operation, changing nothing else. `refresh_one`, `refresh_all`: an owned operation can copy and verify objects onto an in-service placement. `repair_finishes`, `drain_finishes`: repair and drain can always complete. |

### Edge cache

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Runtime.EdgeCache` | The shared edge cache: which responses may be stored (`storable`), entries keyed by resource and the origin's publication generation, the announce, adopt, commit protocol for a visibility change, the freshness cap, and what an edge serves while the origin is down. | `never_stores_private`: every entry came from an anonymous request and a response marked public that set no cookie. `bypass_never_hits`: a request that bypasses the cache is never answered from it. `hit_is_current`: a hit serves exactly what the origin currently publishes for that resource. `restricted_never_served`: once a restricting change has committed, no edge serves the resource from the cache. `hit_is_fresh`, `outage_serves_only_independent`: freshness is capped and an outage serves only entries marked origin-independent. `storable_iff`: the classification in one statement. |
| `Hub.Runtime.EdgePurge` | Targeted purges on a publication commit or route change, as messages that can be late or lost, with content updates that commit under the current generation and late fills. | `hit_was_public`, `restricted_never_served`: privacy holds with any purge lost or late. `stale_hit_bounded`: a hit that is not current is a public entry younger than the freshness cap. `lose_changes_no_entry`, `deliver_only_removes`: a purge can only take entries away. `delivered_purge_misses`: after delivery the next lookup for the resource misses. |

### Restore

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Runtime.Restore` | The area's SQL records across a database restore, as an extension of `Hub.Lifecycle.Restore`: scan claim tokens and ingress envelopes that name the deployment incarnation, queue execution records with their receipts outside SQL, and a reconciling deployment that claims and admits nothing. | `base_run`, `lift`: every run projects to a run of the lifecycle restore model and every lifecycle run is a run here. `tokens_never_repeat`, `restore_fences_earlier_claims`, `write_needs_current_claim`: a restored counter cannot regrant a token and earlier claims are refused. `mutation_once`, `earlier_envelope_refused`: no mutating envelope is handled twice across restores. `external_effect_once`, `receipt_answers_rerun`: an execution's external effect happens once. `reconciling_admits_nothing`: a reconciling deployment grants, commits, and admits nothing. `Timeline.rewound_was_reached`, `Timeline.finished_not_rerun`: a rewound loop table is a state the loop passed through. |

### Counterexamples and exits

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Runtime.Counterexample` | Ten protocols of the area, each with one rule dropped or the weaker behavior substituted, and a concrete run that reaches the failure the rule prevents. | `ingress_without_nonce_replays`, `eager_gateway_sends_twice`, `unconditional_retry_deletes_replacement`, `unfenced_result_commits_stale`, `completion_only_fence_runs_twice`, `early_prune_reruns`, `chain_outlives_retention`, `raw_copy_corrupts_complete`, `generationless_key_serves_stale`, `commit_before_adopt_serves_stale`: see [Counterexamples](#counterexamples). |
| `Hub.Runtime.Liveness` | Exits for storage work, claimed executions, scans, drains, and staged generations, each of the form "from this state some run reaches that state". | `Result.can_reissue`, `Result.can_complete`, `Loops.execution_can_finish`, `Placement.scan_can_finish`, `Placement.drained_can_be_removed`, `EdgeCache.change_can_commit`: see [Exits](#exits). |

## Exits

Every exit in this area is a reachability statement. None assumes a fair
scheduler and none bounds the time an exit takes.

| Theorem | Module | Statement |
| --- | --- | --- |
| `can_serve` | `Hub.Runtime.Startup` | Exit. From any state, a process whose configuration is admissible and, in hybrid, whose Worker meets its needs reaches serving. |
| `can_settle` | `Hub.Runtime.Mutation` | Exit. From every state the key's guard can clear its pending intent, so a call that timed out can be asked again and answered from a receipt. |
| `nonces_can_be_forgotten` | `Hub.Runtime.Ingress` | Exit. From any reachable state, time passing and one prune empty the ingress nonce table. |
| `rows_can_be_forgotten` | `Hub.Runtime.Egress` | Exit. From any reachable state, time passing and one prune empty the egress nonce table. |
| `Result.can_reissue` | `Hub.Runtime.Liveness` | Exit. Unfinished storage work can always be given a fresh plan against the current fences and the committed cursor. |
| `Result.can_complete` | `Hub.Runtime.Liveness` | Exit. Unfinished storage work can always be completed. |
| `Loops.execution_can_finish` | `Hub.Runtime.Liveness` | Exit. A claimed execution reaches a terminal state without its owner: another worker reclaims and completes it, or a reaper records it dead. |
| `Placement.scan_can_finish` | `Hub.Runtime.Liveness` | Exit. A claimed scan operation reaches a terminal state without its owner, with no placement changed on the way. |
| `Placement.drained_can_be_removed` | `Hub.Runtime.Liveness` | Exit. A draining placement whose live objects are all verified elsewhere can be removed. |
| `EdgeCache.change_can_commit` | `Hub.Runtime.Liveness` | Exit. A change to any resource that is not immutable can always be committed: announce, every edge adopts, commit. |
| `interrupted_item_recoverable` | `Hub.Runtime.LoopRollout` | Exit. An item left claimed by a stopped process, with claims left, can be reclaimed and completed by any other worker, under that worker's version. |
| `exhausted_item_ends_unapplied` | `Hub.Runtime.LoopRollout` | Exit. An item left claimed with no claims left can be recorded dead, with no effect committed for it. |
| `controller_can_start` | `Hub.Runtime.DrainLiveness` | Exit. From any state, whoever holds other operations, a worker can come to own a fresh controller operation. |
| `repair_finishes` | `Hub.Runtime.DrainLiveness` | Exit. From any state the invariant holds of, a live object can be copied to and verified on any placement in service. |
| `drain_finishes` | `Hub.Runtime.DrainLiveness` | Exit. A placement the policy has dropped can be drained and deleted when another placement stays in service, leaving every live object held and recorded there. |
| `purges_can_drain` | `Hub.Runtime.EdgePurge` | Exit. Every purge in transit can be delivered, leaving what the origin publishes unchanged. |
| `restored_can_work` | `Hub.Runtime.Restore` | Exit. After any restore the admitted deployment can reach normal operation, where it grants scan claims again. |

## Counterexamples

| Theorem | Module | Statement |
| --- | --- | --- |
| `two_replicas_both_inside` | `Hub.Runtime.Topology` | A lease kept in each process's memory: two replicas each take their own and both are inside at once. |
| `ingress_without_nonce_replays` | `Hub.Runtime.Counterexample` | Without the ingress nonce, the same mutating envelope passes twice; the specified origin refuses the second as replayed. |
| `eager_gateway_sends_twice` | `Hub.Runtime.Counterexample` | A gateway that deletes rows expired on its own clock lets a slower replica admit the request again, and the upstream is called twice. |
| `unconditional_retry_deletes_replacement` | `Hub.Runtime.Counterexample` | An executor that follows a conditional mismatch with an unconditional delete removes an object nobody reviewed. |
| `unfenced_result_commits_stale` | `Hub.Runtime.Counterexample` | A native that does not compare fences commits a result issued before a placement change. |
| `completion_only_fence_runs_twice` | `Hub.Runtime.Counterexample` | With the effect outside the fenced completing transaction, a job taken over after its claim expired runs its effect twice. |
| `early_prune_reruns` | `Hub.Runtime.Counterexample` | A consumer that creates its record on delivery runs a pruned job again on a late redelivery. |
| `chain_outlives_retention` | `Hub.Runtime.Counterexample` | With follow-ups enqueued before the parent completes, a finished follow-up runs again although its record was kept longer than the redelivery bound. |
| `raw_copy_corrupts_complete` | `Hub.Runtime.Counterexample` | A copy that bypasses the per-key guard leaves a complete placement holding bytes that are not the live object's. |
| `generationless_key_serves_stale` | `Hub.Runtime.Counterexample` | A lookup that ignores the generation serves a page from the cache after it was made private. |
| `commit_before_adopt_serves_stale` | `Hub.Runtime.Counterexample` | A change committed before an edge adopted the generation is not seen by that edge, which serves the old page. |
| `eager_run_sends_twice` | `Hub.Runtime.EgressRules` | The switched gateway with the skew margin dropped: the replayed run sends one request to the upstream twice. |
| `eager_body_applies_both_versions` | `Hub.Runtime.LoopRollout` | With the effect applied at claim time, an item taken over across versions receives both versions' effects; the specified loop commits one and refuses the other. |
| `stale_row_drain_loses_last_copy` | `Hub.Runtime.DrainRules` | A drain guard that accepts any presence row: the provider lost the object after the row was written, the drain removes the copy that exists, and a live object is on no placement. |
| `purge_only_hide_serves_private` | `Hub.Runtime.EdgePurge` | Hiding a resource by purge alone, with no generation change: the purge is lost and the private page is served. |
| `counter_only_token_admits_old_holder` | `Hub.Runtime.Restore` | A scan claim token that is the counter alone: after a restore the counter is granted again and a claim holder from before the restore passes the fence. |
| `unbound_envelope_replays` | `Hub.Runtime.Restore` | An ingress envelope that names no incarnation: a mutation accepted after the capture is accepted again by the restored deployment, whose nonce table lacks its row. |
