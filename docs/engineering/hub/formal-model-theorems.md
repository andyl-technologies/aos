# Formal model: what is proved

This page lists the theorems of the [Hub formal model](formal-model.md) that
an implementation relies on, by area. It names the headline theorems, the
exits, and the counterexamples. Each module's opening comment in
`formal/hub/Hub/` lists the rest, including the supporting lemmas.

Three kinds of statement recur:

- A **safety** theorem holds in every state the protocol can reach, under
  every interleaving of its actors, crashes, lost replies, and clock
  readings.
- An **exit** is a `CanReach` theorem: from every reachable state some run of
  allowed steps reaches the named goal. It rules out a stuck state. It does
  not promise that a scheduler takes that run.
- A **counterexample** defines the protocol with one rule dropped, or with the
  weaker behavior the rule replaces, and exhibits a concrete run that reaches
  a bad state. It is the reason the rule exists.

Every protocol module also proves that its executable `check` accepts exactly
the allowed steps (`check_sound` and `check_complete`, or `check_iff`), that a
replay takes only protocol steps (`replay_reaches`, `trace_reaches`, or
`run_reaches`), and that no guard is an unprotected snapshot read
(`guards_backed`). Those are not repeated in the tables.

Names are given as they appear in the named module. Where two modules of one
area use the same name, the table names the module.

## Shared substrate

### Transition systems

| Theorem | Statement |
| --- | --- |
| `Star.invariant` | A predicate that holds in the first state and is preserved by every step holds in every reachable state. Every safety theorem is an instance. |
| `CanReach.now`, `CanReach.after`, `CanReach.extend` | A goal that holds now, after one step, or from a later state can be reached. Every exit is built from these. |

### SQL transactions and isolation (`Hub.Sql`)

| Theorem | Statement |
| --- | --- |
| `Batch.run_eq_some_iff`, `Batch.run_eq_none_iff` | A checked batch commits exactly when every guard holds in the state its predecessors left, and rolls back exactly when one fails. |
| `Batch.commit_all_or_nothing`, `Batch.commit_unchanged` | After a batch the database holds every write or is untouched. |
| `Batch.commit_idempotent` | A batch whose commit falsifies its own guards changes the database at most once, however often it is sent again. |
| `Batch.runAsserted_eq_run` | A batch checked only by a final `CHECK (ok = 1)` assertion commits under the same conditions, to the same state, as the per-statement row-count form, when each statement's trace is fresh, exact, and independent. |
| `snapshot_serial`, `snapshot_invariant` | Under a discipline (every pair of transactions is stable, shares a lock taken before the read, or is fenced by a counter both advance), every statement-snapshot run reaches only states the atomic model reaches, so every atomic-step invariant carries over to PostgreSQL READ COMMITTED. |
| `guarded_serial` | Transactions whose guards are all backed, with stable facts that are in fact stable, refine the atomic model. |
| `cas_at_most_one`, `latch_at_most_one` | Among transactions that compare one version (or one unspent latch) at commit and advance it, at most one commits, under any schedule and either isolation level. |
| `uniqueKey_at_most_one`, `uniqueKey_exactly_one` | At most one insert of a key commits; in each interleaving of two inserts exactly one does, identically under both isolation levels. |
| `step_abort_releases` | After an abort the transaction is not in flight and the database is unchanged: no lock outlives a rollback. |
| `lockFirst_exclusive`, `epochCas_exclusive` | Either repair of the collection write skew is safe under every schedule: apply locks the state row before its absence read, or ticket begin compares and advances the epoch. |
| `writeSkew_reached`, `writeSkew_not_serial` | Counterexample. With apply reading "no ticket" before it locks, and ticket begin locking without advancing the epoch, statement-snapshot isolation ends with an active ticket and an active deletion job on one key; no atomic run reaches that state. |
| `runBatch_eq_run`, `runBatch_error_index` | The concrete row database the vectors replay agrees with the abstract batch, including the failing statement it reports. |

### Object store (`Hub.Store`)

| Theorem | Statement |
| --- | --- |
| `conditional_delete_spares_replacement` | After any run of requests since a review, a conditional delete naming the reviewed object refuses to remove a different object at that key, a byte-identical replacement included. |
| `identical_upload_differs`, `etag_size_accepts_replacement` | Two uploads of the same bytes agree on digest, size, and ETag and differ only in upload version, so a reviewer that compares ETag and size accepts a replacement. |
| `split_delete_serialized` | Read, compare, then unconditional delete equals an atomic conditional delete when nothing writes the key in between. |
| `split_delete_unserialized`, `read_then_delete_removes_replacement` | Counterexample. With a writer in between, read-then-delete removes an upload nobody reviewed. |
| `probe_accepts_conditional`, `probe_rejects_ignored`, `probe_rejects_unsupported`, `probe_leaves_keys` | The capability probe passes exactly the provider class with a real atomic condition, and leaves its own key absent and other keys untouched. |
| `positiveProbe_accepts_ignored` | Counterexample. A probe without the negative case accepts a provider that ignores the condition. |
| `listing_shows_settled`, `listing_may_omit_fresh` | A listing shows every key older than the lag and may omit younger ones. |

### Effects with unknown outcomes (`Hub.Effect`)

| Theorem | Statement |
| --- | --- |
| `Inv.reach` | The guard's invariant holds in every reachable state, including after a crash, a database restore, and receipt retirement. |
| `one_at_a_time`, `land_only_pending`, `quiet_without_intent` | At most one request can still take effect at a key, it belongs to the pending intent, and with no intent pending nothing in flight can land. |
| `settle_sound`, `settle_reads_truth` | After settlement no request in flight can land, and what settlement reads is exactly whether the request took effect. |
| `changes_counted`, `settled_matches_provider` | The incarnation counts the provider's visible changes exactly; with nothing pending the guard's record and the provider agree. |
| `delete_removes_reviewed`, `stale_delete_refused` | A delete that can land names the current incarnation, and once the counter has passed an incarnation a delete naming it never begins again, restores included. |
| `receipt_answers_retry`, `dispatched_once` | While a receipt is held a retry is answered from it, and in every run without a database restore each operation is dispatched at most once. |
| `counters_never_fall` | The incarnation and attempt counters never decrease. |
| `fence_ends`, `fence_ends_quiet` | Exit. From every state the pending intent can be cleared by waiting and settling alone, after which nothing can land. |
| `System.other_key_unblocked`, `System.fence_ends` | A step at one key changes nothing another key may do, and every key clears its own fence with the others unchanged. |
| `unbounded_latency_overwrites` | Counterexample. With no bound on how late a request lands, a correctly settled write lands over its successor. |
| `early_settle_deletes_successor`, `fence_expiry_overwrites`, `fence_expiry_forgets` | Counterexample. Settling before the wait, or clearing the fence on expiry, lets an old request destroy or overwrite the next object, or leaves an object with no incarnation. |
| `early_retire_repeats`, `restore_repeats_retired` | Counterexample. Retiring a receipt before the caller released it, or restoring the database after retirement, sends an operation to the provider twice. |

### Clocks (`Hub.Clock`)

| Theorem | Statement |
| --- | --- |
| `liveForAll_not_expired` | A holder that stops acting the skew bound before the expiry, by its own clock, has stopped before any agreeing clock considers the lease expired. |
| `expiredForAll_expired`, `expired_stops_holder` | An expiry passed by the bound on one clock has passed on every agreeing clock. |
| `effect_lands_live` | An effect whose whole budget ends the bound before the expiry lands before any agreeing clock sees the expiry. |
| `disagreement_window` | Between the two tests, two agreeing clocks can answer differently. |
| `advance_can_break_within` | One clock moving alone breaks the bound, so the bound is an assumption and not a consequence. |

### Fenced lease (`Hub.Lease`)

| Theorem | Statement |
| --- | --- |
| `fenced_out` | After a takeover, no token granted before it ever commits a write again. No clock hypothesis. |
| `one_writer_per_generation` | All writes committed under one generation came from one actor with one token. |
| `stale_token_never_current`, `superseded_write_refused` | A superseded token never becomes current again, and its holder's write is refused as superseded. |
| `crash_keeps_durable` | A crash changes neither holder, generation, nor the protected value. |
| `counted_fresh` | Using the next generation number as the token makes tokens unique with no randomness. |
| `reacquirable` | Exit. From any state, any actor with an unused token can come to hold the lease. |
| `takeover_open_to_all` | Once the expiry has passed by the skew bound on one clock, every agreeing replica may acquire. |
| `no_takeover_while_acting`, `no_takeover_while_effect_lands` | While the acting rule lets a holder act on something the database cannot fence, no agreeing replica can acquire. These are the only lease statements that need the skew bound. |
| `admission_only_double_write` | Counterexample. A lease checked only at admission lets two holders write. |
| `no_expiry_stuck` | Counterexample. A lock with no expiry is held forever after its holder crashes. |
| `reused_token_double_write` | Counterexample. A token that repeats lets a superseded holder write. |

### Epoch-fenced collector (`Hub.Epoch`)

| Theorem | Statement |
| --- | --- |
| `applied_plans_valid` | Every plan applied in any run was valid for the resource when applied. No clock anywhere. |
| `one_apply_per_epoch`, `epoch_monotone` | At most one plan is applied from each epoch, and the epoch never decreases. |
| `apply_apply_one_winner`, `mutate_defeats_apply`, `apply_defeats_compared_mutation`, `compared_mutations_one_winner` | In each race between collectors and mutations at one epoch, whichever commits first refuses the other. |
| `collector_can_apply` | Exit. From any state a collector can capture, plan, and apply. |
| `Sweep.referenced_stored` | In the worked instance every referenced object exists in every reachable store. |
| `Sweep.quiet_sound`, `Sweep.ref_not_harmless` | Removing a reference may skip the epoch bump; adding one may not. |
| `Sweep.quiet_ref_deletes_referenced` | Counterexample. A reference added without a bump lets a stale plan delete a referenced object. |

### Durable job (`Hub.Job`)

| Theorem | Statement |
| --- | --- |
| `result_recorded_once`, `result_by_current_claim` | A job's result is recorded at most once, by its last claim. |
| `reclaim_fences_old_owner`, `settled_refuses_owner` | After a reclaim, abandon, or success, the previous owner's heartbeat, completion, and failure are refused. |
| `attempts_bounded` | Attempts and claims never exceed their bounds. |
| `ran_after_prerequisites`, `stalled_not_released` | A job that was ever claimed had every prerequisite succeeded, and a job behind a dead prerequisite is never released. |
| `terminal_final` | A terminal row never changes; the only step that touches it is the prune that deletes it. |
| `prune_keeps_live`, `prune_respects_retention` | A prune removes only terminal rows past retention that no other row needs. |
| `claim_keeps_request`, `fail_new_request` | A reclaim re-issues the same request identity; only a recorded failure starts a new one. |
| `crash_changes_nothing` | A worker crash changes no row. |
| `webhook_backoff_schedule`, `backoff_le_cap` | The retry delays are 20, 40, 80, 160, 320 seconds, capped at one hour. |
| `can_abandon`, `claimable_can_succeed`, `claimed_can_exit`, `blocked_can_succeed`, `stalled_can_cascade`, `terminal_can_be_pruned` | Exit. Every job reaches a terminal state without an operator, including one whose owner died and one behind a dead prerequisite, and every terminal row can be pruned. |
| `lax_release_runs_after_abandon` | Counterexample. Releasing dependents on any terminal state runs a job after its prerequisite was abandoned. |
| `Ownerless.ownerless_dilemma` | Counterexample. A running row with no owner and no expiry is either stuck forever or run twice. |

## Authorization and identity (`Hub.Iam`)

| Theorem | Module | Statement |
| --- | --- | --- |
| `allow_iff`, `justification_sound` | `Kernel` | Access is allowed exactly when a grant on the target's ancestor closure confers the permission, and the reported grant is such a justification. |
| `allow_mono`, `allow_outside_denied`, `allow_inherits` | `Kernel` | Grants only add access, a sibling subtree confers nothing, and what is allowed on a scope is allowed beneath it. |
| `only_owner_administers_iam`, `admin_cannot_publish`, `rank_does_not_order_grants` | `Kernel` | The role table's separations: IAM administration is owner-only, and admin outranks maintainer yet cannot publish. |
| `authorize_within_claims`, `authorize_within_stored`, `authorize_within_grants` | `Kernel` | A credential never confers more than its claims, its stored permissions, or its owner's current grants. |
| `authorize_survives_unrelated_loss`, `authorize_lost_with_grant` | `Kernel` | A credential keeps each permission exactly as long as its owner keeps a justification for it. |
| `exactMatch_drops_unrelated` | `Kernel` | Counterexample. Under permission-set equality, losing the grant behind `publish` denies `read` through the same bearer. |
| `every_org_owned` | `Owners` | Every organization that exists, active or soft-deleted, has a human owner. |
| `guard_fences` | `Owners` | A writer that finds the guard version it read is looking at the row it read. |
| `login_always_allowed`, `login_keeps_membership_when_unsafe` | `Owners` | An identity-provider role mapping never fails a login and never removes the last owner. |
| `org_can_retire` | `Owners` | Exit. Every organization can be soft-deleted and purged. |
| `split_creation_ownerless`, `delete_then_restore_ownerless`, `forced_mapping_ownerless`, `strict_mapping_refuses_login`, `unfenced_double_revoke` | `Owners` | Counterexample. Each weaker rule reaches an ownerless organization or refuses a sole owner's login. |
| `gate_sound` | `Gate` | An admitted request was authorized by the kernel in the one state the gate read: live credential, current owner incarnation, active organization, current grants. |
| `revoked_grant_never_admits`, `lacks_run` | `Gate` | After a revocation commits, no later gate admits on the revoked grant. |
| `recycled_id_never_inherits`, `recreated_principal_starts_empty` | `Gate` | A deleted principal's credential is refused forever, whoever receives its numeric identifier, and a new principal starts with no memberships. |
| `deleted_org_denies`, `prune_only_dead` | `Gate` | Nothing inside an inactive organization is authorized, and pruning removes only credentials the gate already refuses. |
| `deleted_org_can_be_purged`, `deleted_org_can_be_restored`, `token_can_be_removed` | `Gate` | Exit. |
| `split_read_admits_recycled`, `signature_only_admits_revoked` | `Gate` | Counterexample. A two-read gate, or a signature-only gate, admits a credential the one-read gate refuses. |
| `consumed_at_most_once`, `consumed_iff_effect` | `Artifacts` | No single-use artifact's effect is performed twice, and a row is marked consumed exactly when its effect was performed. |
| `absent_stays_absent`, `prune_only_dead`, `artifact_can_be_removed` | `Artifacts` | Pruning re-enables nothing, removes only rows dead on every clock within the skew bound, and can always remove a row. |
| `split_consumption_strands` | `Artifacts` | Counterexample. Consuming and performing the effect in two steps strands a consumed artifact with no effect. |
| `Nonce.accepted_once`, `Nonce.rows_bounded`, `Nonce.can_forget_all` | `Artifacts` | No signed request is accepted twice across replicas with pruning at any time, the table is bounded, and it can always be emptied. |
| `Nonce.eager_prune_admits_replay` | `Artifacts` | Counterexample. Forgetting a nonce at its expiry on a fast clock admits a replay on a slow one. |
| `rotated_dies_after_overlap`, `rotation_never_widens`, `rotation_overlaps` | `Credentials` | A rotated token is dead from the end of the overlap on every clock, its successor stores exactly its permissions, and both are live during the overlap. |
| `one_mint_per_generation`, `stolen_credential_kills_family`, `revoked_never_mints` | `Refresh` | No refresh credential mints two bearers, a second presentation of one revokes the family, and a revoked family never mints again. |
| `session_dies`, `destructive_needs_sudo`, `write_needs_csrf` | `Sessions` | No session outlives its absolute lifetime, destructive operations need recent authentication, and a write needs its own session's CSRF token. |
| `Device.delivered_once`, `Device.approve_clamps` | `Devices` | A device grant delivers one login, carrying only permissions that were requested and that the approver holds. |
| `Passkey.counter_monotone`, `Passkey.clone_detected` | `Devices` | A stored signature counter never decreases, and an assertion at or below an accepted counter is never accepted again. |
| `Passkey.unconditional_update_hides_clone` | `Devices` | Counterexample. An unconditional counter update lets a cloned authenticator lower the counter. |
| `prunable_dead`, `family_can_be_removed`, `session_can_be_removed`, `Device.device_can_be_removed` | `Credentials`, `Refresh`, `Sessions`, `Devices` | Every credential row can be pruned, and only once it is dead on every clock within the skew bound. |

## Retention kernel (`Hub.Retention`)

| Theorem | Module | Statement |
| --- | --- | --- |
| `sort_perm`, `sortUnique_idem` | `Order` | Over a strict order, any two orderings of the same values sort to the same list, and the deduplicating sort is idempotent. |
| `parse_render`, `render_parse`, `render_injective` | `Semver` | Text that parses is exactly the canonical spelling of its version, so accepted text needs no normalization. |
| `precedence_strict`, `cmpDecimal_value` | `Semver` | Precedence is a strict total order, and numeric identifiers compare as the numbers they denote at any size. |
| `documented_chain`, `documented_unbounded`, `rejected_forms` | `Semver` | The documented precedence chain and the unbounded-number case hold, and each rejected spelling is not a version. |
| `canonical_idem`, `parse_matches`, `parse_render` | `Requirement` | Canonicalization is idempotent, the stored requirement selects exactly what the typed text selects, and canonical text parses to itself. |
| `prerelease_filtered`, `rejected_syntax` | `Requirement` | With prereleases excluded none matches, and each unsupported syntax is refused with its stated reason. |
| `recent_perm`, `recent_ignores_ineligible` | `Selector` | `recent_releases` is a function of the set of eligible releases alone: input order and ineligible releases do not change it. |
| `recent_mem`, `recent_length`, `recent_newest` | `Selector` | Every selected release is eligible, at most `count` are selected, and no unselected candidate ranks before a selected one. |
| `strictCandidate`, `documented_oid_tie`, `documented_id_tie` | `Selector` | The five-key ranking is a strict total order; the documented tie-breaks hold. |
| `selected_usable`, `release_root_usable` | `Selector` | Every release any selector term selects is a verified, complete release of the registry. |
| `union_monotone`, `all_contains` | `Selector` | Adding selector terms never drops a root, and `all_releases` contains what every other term selects. |

## Delivery kernel (`Hub.Delivery`)

| Theorem | Module | Statement |
| --- | --- | --- |
| `parsePath_render`, `parsePath_segments` | `Route` | An accepted path has one spelling and no empty or dot segment. |
| `select_longest`, `select_unique`, `select_perm` | `Route` | The selected route is the longest matching base, and with distinct bases the choice does not depend on candidate order. |
| `partition_selects_one`, `isPartition_sound` | `Route` | A hash-range partition selects exactly one range for every bucket, and the decision procedure establishes that. |
| `gap_not_partition`, `overlap_not_partition` | `Route` | A range set with a gap or an overlap is not a partition. |
| `Inv.reach`, `no_anonymous_route_unless_public`, `private_route_scoped` | `Access` | In every reachable configuration every enabled route is admitted by its surface's visibility; a non-public surface has no enabled anonymous route. |
| `narrowing_refused`, `lockDown_allowed` | `Access` | Narrowing visibility is refused while an enabled route would be too broad, and the lock-down that disables those routes in the same step is always admitted. |
| `anonymous_only_public`, `private_needs_proof`, `inadmissible_needs_principal` | `Access` | At request time an anonymous request is served only on an anonymous route of a public surface, and a route its surface does not admit serves only an authorized principal. |
| `canReach_visibility`, `canReach_removed` | `Access` | Exit. Any visibility is reachable in one step, and any route can be removed. |
| `route_gate_alone_leaks`, `Stale.stale_enable_breaks` | `Access` | Counterexample. The route gate alone, or an enable that trusts an earlier visibility read, reaches a private surface with an anonymous route. |
| `resolve_within`, `partial_within`, `unsatisfiable_reports_length` | `Http` | A resolved range is non-empty and inside the representation, and a 416 carries the complete length. |
| `ifMatch_overrides`, `ifNoneMatch_overrides`, `body_requires_preconditions` | `Http` | Precondition precedence follows RFC 9110, and bytes are sent only for a `GET` whose preconditions all passed. |
| `stale_date_serves_full`, `ifRange_mismatch_full` | `Http` | An `If-Range` validator that does not match exactly yields the full representation, never a partial one. |
| `absent_decision`, `protocol_equivalent` | `Http` | An absent object yields 412 or 404 and never 304, and two origins holding the same verified representation decide every request alike. |
| `confidential_never_shared`, `terminal_never_shared`, `authenticated_route_never_shared`, `restricted_surface_never_shared` | `Response` | No confidential response, no 404, 412, or 416, and no response on a non-anonymous route or non-public surface is shared-cacheable. |
| `retry_before_start_only`, `auth_failure_never_retries` | `Response` | An origin failure is retried only before the response starts, and never after an authorization failure. |
| `served_eligible`, `plan_spec`, `run_spec` | `Placement` | A response is served only from an eligible placement of the route's policy, in failover order. |
| `not_found_iff`, `known_never_not_found`, `no_eligible_fails` | `Placement` | The answer is 404 exactly when the object is absent from the authoritative inventory; a known object with no eligible placement is a failure. |
| `unknown_presence_ineligible`, `unknown_watermark_ineligible`, `shard_outside_range_ineligible` | `Placement` | A placement without a presence record, without a watermark, or outside its shard range is never read. |

## Storage authority (`Hub.Authority`)

| Theorem | Module | Statement |
| --- | --- | --- |
| `Timing.standard_valid`, `Reading.qualified_agree` | `Timing` | The lease constants are valid, and two qualified readings of one instant agree within the named skew. |
| `usable_needs_fresh`, `one_revision_per_generation` | `Admission` | Nothing is usable without a fresh ledger watermark equal to the SQL head, and each generation has one revision. |
| `can_block`, `can_retire` | `Admission` | Exit. Unless retired, a blocking or retiring decision is always accepted. |
| `no_fork`, `one_receipt_per_generation` | `Ledger` | Two different publications for one generation cannot both be recorded, now or later. |
| `reach_generation_monotone`, `receipts_immutable`, `reservations_permanent` | `Ledger` | The generation never decreases, and receipts and reservations are never removed, changed, or transferred. |
| `replay_changes_nothing`, `refusal_changes_nothing` | `Ledger` | A replayed or refused request changes nothing. |
| `restored_image_cannot_reopen`, `behind_never_usable` | `Reconcile` | No restored SQL image is usable while the ledger's head is not admitted or the two disagree on the generation. |
| `ledger_never_records_older`, `acked_was_recorded` | `Reconcile` | Whatever is sent, a newly recorded receipt is above the ledger's head, and SQL never acknowledges what the ledger did not record. |
| `agreement_reachable` | `Reconcile` | Exit. From every reachable state, after any restore and any lost message, reconciliation can complete. |
| `ack_only_reopens_after_restore` | `Reconcile` | Counterexample. Trusting the stored acknowledgement alone reopens an authority after a restore. |
| `issue_spec`, `run_monotone`, `run_expected` | `Issuer` | An issued lease names the journal's epoch and next sequence and is counted in the largest expiry; no transition lowers generation, sequence, expiry, or clock floor; each transition expects exactly the journal it was prepared from. |
| `readmit_needs_denial_and_cutoff`, `denied_refuses_issue` | `Issuer` | A denied journal issues nothing, and re-admission needs a prior denial and the cutoff passed. |
| `install_refuses_used`, `installInto_keeps_existing` | `Issuer` | Installation refuses a used namespace and never replaces an existing journal. |
| `bounded_revocation`, `dispatch_before_cutoff` | `Revocation` | Every provider call under a lease happens strictly before the largest issued expiry plus the dispatch pause. |
| `no_epoch_overlap`, `old_epoch_cannot_validate` | `Revocation` | Every dispatch of an older generation precedes the admission of every later one, and after it no older lease passes a time check. |
| `sequence_never_reused`, `crash_consumes_sequence` | `Revocation` | A lease sequence is never reused, also when the issuer crashes after persisting and before returning the token. |
| `early_reopen_overlaps`, `unpersisted_token_exceeds_cutoff` | `Revocation` | Counterexample. Re-admission without the cutoff, or a token returned before its journal write, lets two generations act at once. |
| `older_never_follows_newer`, `floor_never_lowers` | `Verifier` | At a key, an older generation never acts after a newer one, with no clock assumption. |
| `denial_raises_floor`, `fork_refused` | `Verifier` | An observed denial refuses every lease of that generation or older, and a forked lease is refused. |
| `lease_alone_never_deletes`, `pending_blocks_every_lease` | `Verifier` | A valid lease does not bypass the per-key guard: it cannot delete alone, and a pending intent blocks every lease. |
| `floorless_accepts_older_epoch` | `Verifier` | Counterexample. A verifier with no durable floor accepts an older epoch after a restart. |
| `used_namespace_never_installs`, `marks_never_roll_back`, `keys_permanent` | `Lifetime` | An empty journal is never installed for a used namespace, installed marks never decrease, and key rotation keeps every earlier verifier key. |
| `partial_install_completes` | `Lifetime` | Exit. A partial installation can always complete. |
| `can_block`, `can_retire`, `can_reopen`, `issuance_never_deadlocks` | `Exits` | Exit. The authority can always be blocked, retired, reopened after the cutoff, and can issue again. |
| `unknown_key_blocks_no_other_key`, `issuance_despite_unknown_keys`, `key_fence_ends` | `Exits` | An unknown outcome at one key blocks neither another key nor issuance, and every key's fence ends. |

## Binary cache (`Hub.Cache`)

The cache is one transition system over tickets, inventory, roots, marks,
plans, and deletion jobs, because every safety property here is about an
interleaving across them. What is still open for this area is listed under
[Limits](formal-model.md#limits).

| Theorem | Module | Statement |
| --- | --- | --- |
| `rooted_object_kept` | `Safety` | In a reachable state, an active object kept alive by a root reason active at the head mark's cutoff is, after any step of any actor, still active with its narinfo and NAR stored. |
| `live_bytes_kept`, `ticketed_bytes_kept` | `Safety` | A reachable live object, and an object under an active or uncovered write ticket, is never deleted. |
| `landing_removes_only_condemned` | `Safety` | A delete request that lands removes only an object the plan condemned. |
| `served_closure_present`, `served_narinfo_has_nar` | `Safety` | If a narinfo is stored on a placement, the narinfo and the archive of every store path in its closure are stored on that placement. No interleaving of uploads, collection, abandoned deletions, and late delete requests leaves a served path with a missing dependency. |
| `dependency_deleted_last` | `Safety` | Physical deletion is referrer-first: a delete request for a narinfo may be in flight on a placement only while no narinfo that refers to it is stored there. |
| `apply_spares_rooted`, `rooted_stays_active` | `Safety` | An apply tombstones no rooted object. |
| `apply_spares_ticketed` | `Safety` | An apply tombstones only its plan's candidates, and none with an upload in progress on its narinfo or its archive. |
| `apply_leaves_no_dangling` | `Safety` | No object left active by an apply refers to one the apply tombstoned: a candidate the apply skips takes everything it refers to out of the applied set with it. |
| `tombstoned_root_blocks_apply` | `Safety` | A root on a tombstoned object revives nothing and blocks every later apply until the path is republished or the root removed. |
| `collectable_antitone` | `Objects` | Collection is monotone over root reasons: adding a root never makes more collectable. |
| `capability_dead_before_recovery` | `Objects` | Under the standard constants a presigned upload capability is dead on the provider's clock before a ticket may be recovered. |
| `markSet_valid`, `markSet_reach` | `Closure` | The marked set computed as a reachability closure passes mark validation for every catalog and every set of roots, and everything in it is kept alive by a root. A correct marker's completion is refused only because the epoch moved. |
| `byRank_referrersFirst` | `Closure` | When references are acyclic apart from self-reference, sorting by rank lists referrers before what they refer to. No safety theorem depends on it. |
| `apply_then_apply_refused`, `root_change_then_apply_refused`, `apply_then_refresh_publish_refused` | `Accounting` | Of two applies from one epoch, or an apply and a root change, whichever commits first refuses the other. |
| `apply_needs_acknowledgement`, `acknowledge_deletes_nothing` | `Accounting` | The first sweep of a cache must be acknowledged, and the acknowledgement deletes nothing. |
| `failed_refresh_preserves`, `failed_inventory_preserves`, `failed_mark_preserves` | `Accounting` | A failed refresh, inventory, or mark leaves the previous state in force. |
| `counted_at_most_once`, `complete_only_when_gone`, `abandon_reclaims_nothing` | `Accounting` | Reclaimed bytes are counted at most once, only for an object confirmed gone, and an abandoned job reclaims nothing. |
| `quota_never_exceeded`, `confirmed_deletion_discharges_once`, `unconfirmed_keeps_charge` | `Accounting` | Committed quota never exceeds the limit; a confirmed deletion returns its bytes once; bytes of a deletion that was given up stay charged. |
| `write_off_needs_leak` | `Accounting` | A write-off is accepted only for a location a leak record names and that is empty: bytes still stored are never written off. |
| `begin_checks_references` | `Accounting` | A narinfo ticket is admitted only when the narinfo of every other store path it refers to is already stored on the placement, so a closure is uploaded dependencies first. |
| `apply_never_waits_for_tickets`, `apply_takes_whole_plan` | `Accounting` | Whether an apply is accepted does not depend on the ticket table: tickets decide only which candidates it skips. With no upload on any candidate, an ordered plan closed from above is tombstoned whole. |
| `death_writes_leak`, `leak_outlives_job`, `prune_keeps_charges` | `Leak` | The step that makes a deletion job dead writes a leak record for its location; no step on the job table removes one; pruning a job row changes neither the ledger, the committed counter, nor the leak records. |
| `charge_explained` | `Leak` | In every reachable state the committed counter is the ledger's total, and every location with a nonzero charge holds an object, has an unfinished deletion job, or has a leak record. |
| `ticketed_orphan_kept`, `apply_spares_held_keys` | `Orphan` | An archive a holding ticket guards, on the archive itself or on a narinfo that names it, survives every step, and an apply creates no job for it. |
| `apply_jobs_condemned`, `apply_jobs_observed` | `Orphan` | An apply creates a job only for a key every catalogued store path needing it has given up, and only at a location the last inventory saw holding the object the job names. |
| `Roots.stale_epoch_refused`, `Roots.failed_refresh_not_published`, `Roots.renew_keeps_rooting`, `Roots.retired_index_refused` | `Roots` | A root change at a stale epoch is refused, a failed refresh publishes nothing, a lease renewal never unroots, and a retired subscription accepts no index advance. |
| `Ticket.prunable_not_holds`, `Ticket.guards_need` | `Tickets` | A prunable ticket no longer protects any key, and a narinfo ticket guards every key its narinfo needs: the archive and the narinfo of every path it refers to. |
| `building_can_end`, `mark_can_fail`, `Roots.crashed_refresh_can_be_reaped` | `Liveness`, `Roots` | Exit. An inventory build, a mark, and a crashed refresh can always end. |
| `ticket_can_leave_active`, `tickets_can_settle`, `every_ticket_released`, `can_come_to_rest` | `Liveness` | Exit. Every ticket is eventually released, and a quiet cache with a fresh inventory is always reachable. |
| `claim_accepted` | `Drain` | A started, unfinished deletion job that has claims left is claimable at a late enough clock reading: its prerequisites have cleared every narinfo that would refuse the claim. |
| `deletion_can_drain` | `Drain` | Exit. From every reachable state, steps of workers and the scheduler alone, with no operator step, reach a state with no unfinished deletion job, leaving the tickets, the inventory, the catalog, the store, and the presence rows unchanged. The run shown lets every claim expire. |
| `requests_can_close`, `deletion_can_be_abandoned` | `Liveness` | Exit. Once deletion has drained its delete requests can close, and an operator's abandon remains a second way to finish a job. |
| `inventory_begin_reachable` | `Liveness` | Exit. From every reachable state, steps of workers, the scheduler, and the reaper alone reach a state in which a scanner may begin an inventory at any clock reading. |
| `publish_reachable`, `begin_ignores_inventory` | `Liveness` | Exit. An inventory can be published with uploads in progress, and uploads never wait for an inventory. |
| `publish_decides_tombstones` | `Liveness` | After an inventory a tombstone is revived or its narinfo is recorded missing everywhere. |
| `mark_can_complete` | `Reclaim` | A mark begun at the current epoch can be completed with the computed closure, whatever the catalog holds. |
| `collection_can_apply` | `Reclaim` | Exit. From a reachable state with a published inventory, no attempt building, destructive collection enabled, every subscription fresh, and no coverage error at the marker's cutoff, a marker, a planner, and an applier reach an applied plan over the given candidates and orphans. The run changes no ticket and stores nothing, and tombstones every candidate when no upload holds one. |
| `unrooted_can_be_collected` | `Reclaim` | Exit. Under the same hypotheses, an active object the roots do not keep alive, that no other active object refers to, and that no upload holds, is tombstoned by one mark, plan, and apply with no operator step. |
| `skew_serves_narinfo_without_nar` | `Counterexample` | Counterexample. With the apply against ticket-begin write skew, a narinfo is served whose NAR was deleted. |
| `etag_only_deletes_fresh_upload` | `Counterexample` | Counterexample. A delete that compares ETag and size only removes a fresh upload of the same bytes. |
| `live_root_query_collects_rooted` | `Counterexample` | Counterexample. A mark computed against the live root query collects an object a root keeps. |
| `pruned_ticket_orphans_upload` | `Counterexample` | Counterexample. Pruning a finished ticket no inventory covered leaves an upload nothing accounts for. |
| `stale_scan_resurrects` | `Counterexample` | Counterexample. A scan that overlaps deletion reactivates a row whose object is being deleted. |
| `lax_dependency_serves_narinfo_without_nar` | `Counterexample` | Counterexample. A NAR job released when its narinfo job is merely terminal deletes a NAR whose narinfo is still served. |
| `bottom_up_serves_broken_closure` | `Counterexample` | Counterexample. Deleting dependencies first removes a dependency's narinfo while its referrer is still stored; if the referrer's deletion is then abandoned, the next inventory makes it an active path with a missing dependency for good. |

## OCI registry (`Hub.Oci`)

| Theorem | Module | Statement |
| --- | --- | --- |
| `reachable_present` | `Safety` | In every reachable state, every digest reachable from a tag, release root, history entry, lease, or upload or publication in flight, through active manifests, has an active row and an object on every placement the row records. |
| `delete_spares_kept`, `active_survives` | `Safety` | A provider delete, arriving at any time, leaves the object of every row that is not `deleting`; no single step removes an active row. |
| `pushed_present` | `Safety` | A push whose catalog step commits leaves the row active and its object on every named placement. |
| `reachable_blocks_apply` | `Safety` | An apply whose candidates include a reachable digest is refused. |
| `writer_defeats_apply`, `apply_defeats_writer`, `tombstone_blocks_writers` | `Safety` | Of a catalog-affecting writer and an apply ready in one state, whichever commits first refuses the other, and writers wait while any row is tombstoned or deleting. |
| `quiet_keeps_applicable` | `Safety` | A quiet step (object write, claim release, delete landing, root removal) cannot invalidate a plan. |
| `drop_restarts_grace`, `apply_waits_for_grace` | `Safety` | Removing a row's last root starts its grace in that step, and an apply tombstones only rows whose grace has passed on the applier's clock. |
| `lock_has_live_run`, `one_applying_run`, `finalize_accounts` | `Safety` | The lock is held only by one applying run, and finalization accounts for every candidate. |
| `ordinary_classified`, `catalog_affecting_serialized`, `quiet_harmless` | `Writers` | Every ordinary writer is catalog-affecting or quiet and not both; the first kind is serialized with every plan, the second cannot invalidate one. |
| `applying_can_complete`, `lock_can_release`, `can_unlock` | `Liveness` | Exit. An applying run can always be finalized with nothing outside the database cooperating, so a refused writer can always be admitted later. |
| `planned_can_abort`, `claim_can_release`, `garbage_collectable` | `Liveness` | Exit. A planned run can be aborted, a claim released, and an unrooted, unreferenced row collected. |
| `stale_lock_deletes_tagged` | `Counterexample` | Counterexample. With the lock tested by an unbacked read of another table, a tag names a digest whose row and object were deleted. |
| `standalone_stamp_skips_grace` | `Counterexample` | Counterexample. A planner that stamps rows on its own lets a manifest be tombstoned at the reading at which it was untagged. |
| `rigid_stuck`, `rigid_blocks_writers` | `Counterexample` | Counterexample. If an applying run leaves only by confirming every action, one action that can never succeed holds the lock forever and every writer is refused. |
| `append_once`, `stale_claim_refused`, `renewed_blocks_fail` | `Upload` | An append at an offset commits once; a superseded completion holder is fenced; a renewing holder is neither failed nor taken over. |
| `cleaned_leaves_nothing`, `terminal_final` | `Upload` | When every chunk record is cleaned no staging object remains, and a terminal session's reservation was settled once. |
| `can_terminate`, `chunks_can_clean`, `completing_can_complete` | `Upload` | Exit. Every session ends, every staging object can be cleaned, and a completing session can complete whoever held it. |
| `unrenewed_long_push_fails` | `Upload` | Counterexample. A completion claim that is never renewed fails every push longer than the claim. |
| `conservation`, `charged_once`, `release_once`, `commit_once` | `Quota` | Use equals the reserved and committed bytes and stays within the limit through every crash and retry; a digest is charged once; a release or commit is taken once. |
| `can_release` | `Quota` | Exit. Every reservation can be released. |
| `stamped_has_no_root`, `release_tag_final`, `move_writes_history` | `Manifest` | A stamped digest has no root in any repository, release tags are immutable to manual writers, and a tag move writes its history row in the same step. |
| `same_repository_check_stamps_tagged` | `Manifest` | Counterexample. A root check scoped to the deleting repository stamps a digest another repository still tags. |
| `usable_exact`, `usable_empty_means_empty`, `mutation_retires_generation`, `superseded_refused` | `Inventory` | A usable inventory generation lists exactly what the placement holds, any object writer retires it, and a superseded builder is fenced. |
| `can_complete` | `Inventory` | Exit. A usable generation can always be built, whoever holds the lease. |
| `derived_token_seals_incomplete` | `Inventory` | Counterexample. With a token derived from the placement, a stalled builder seals another builder's empty generation. |
| `deleted_leaves_nothing`, `fence_blocks_writers`, `committed_final` | `Purge` | A deleted registry leaves no object and no request that could create one; the fence excludes every writer; deletion is final. |
| `fence_can_release`, `empty_can_delete` | `Purge` | Exit. The fence can always be released, and an empty retired registry can be deleted. |
| `unsettled_inventory_strands_object` | `Purge` | Counterexample. Listing before write intents settle deletes a registry that still holds an object. |
| `mutation_voids_plan`, `unapplied_sends_nothing`, `executed_accounts` | `Repair` | Any catalog-affecting writer voids a repair plan, an unapplied plan sends no delete, and an executed plan accounts for every target. |
| `planned_can_abort`, `applying_can_execute` | `Repair` | Exit. |
| `action_exits`, `action_result_once`, `stale_worker_refused` | `Action` | A sent action always reaches confirmed or dead, records one confirmation, and refuses a superseded worker. |
| `deleteMode_refuses_ignored`, `ignored_condition_deletes_replacement` | `Action` | A provider that ignores the delete condition is never sent a delete, because the same request removes a replacement there. |
| `pull_exact`, `pull_refuses_uncatalogued` | `Action` | A pull serves only catalogued bytes with the catalogued entity tag, and refuses a digest whose row is not active. |

## Direct upload (`Hub.Upload`)

| Theorem | Module | Statement |
| --- | --- | --- |
| `committed_holds_admitted`, `commit_by_own_promotion`, `verified_bytes_only` | `Safety` | A committed session's final key holds exactly the admitted bytes, at an incarnation its own promotion produced. |
| `commit_excludes_abort`, `permit_fences_abort`, `one_winner` | `Session` | Commit and abort or reap are mutually exclusive: once the promotion permission is issued only commit or rollback is accepted, and of two transitions from one version one wins. |
| `abort_side_never_promoted`, `abort_side_cannot_land`, `terminal_row_fixed` | `Safety` | A session on the abort side never promoted and cannot land at the final key, and a terminal row never changes. |
| `quota_settles_once` | `Session` | A session's quota is settled exactly once. |
| `aborted_leaves_nothing`, `committed_accounting`, `deleted_journal_resolved` | `Safety` | An aborted session leaves no reservation, staging object, or unaccounted leak, and a deleted journal belonged to a resolved session. |
| `upload_touches_only_staging`, `final_changes_only_by_guard`, `landing_is_reserved_promotion` | `Safety` | No client capability writes the final key; the final key changes only through its guard, by the reservation holder's promotion. |
| `never_final`, `other_session`, `issued_ends_with_admission` | `Staging` | A part capability never names the final key or another session and never outlasts the admission. |
| `late_part_caught`, `verified_then_copied` | `Staging` | A part that lands after verification is caught, and only verified bytes are copied. |
| `unqualified_corrupts` | `Staging` | Counterexample. At a provider that accepts a part after completion, the staging object changes after it was verified. |
| `promotion_dispatched_once`, `answered_promotion_refused`, `sql_replay_refused` | `Safety` | A promotion is dispatched once, and a replay of an answered promotion or a committed transition is refused. |
| `mutation_once`, `one_outcome`, `settled_quiet`, `part_content_fixed` | `Journal` | A journal mutation is attempted at most once, the journal records one outcome, a settled journal accepts nothing further, and a part's content never changes. |
| `decide_never_erases`, `journal_becomes_admissible` | `Cleanup` | The cleanup alarm deletes only a settled journal with no pending effect, and every journal eventually qualifies. |
| `deadline_alone_erases_fence` | `Cleanup` | Counterexample. An alarm that deletes on the deadline alone erases the record that fences an unresolved effect. |
| `claim_one_winner`, `claim_holds_slot`, `promoting_not_claimed`, `unknown_not_claimed`, `finalize_needs_evidence` | `Reaper` | Of two reapers one wins; a reap claim releases nothing; a promoting or unknown-outcome session is left alone; finalization needs evidence. |
| `visited_within`, `fromStart_misses` | `Reaper` | A round-robin cursor reaches every candidate within a bound; a sweep that restarts from the beginning starves the tail. |
| `grant_dead_at_reap` | `Session` | With skew below the reap grace, every part capability is dead on every clock when the reaper may claim. |
| `session_can_finish`, `session_ends_clean`, `promoting_can_resolve`, `aborting_can_abort`, `later_session_can_reserve`, `key_can_be_freed` | `Liveness` | Exit. Every admitted session ends with nothing left behind, from `promoting`, from `abort_unknown`, and from any state a crashed broker leaves, and the final key can always be reserved again. |
| `Native.refines`, `Runtime.landing_reserved`, `Runtime.session_can_finish` | `Native` | The hybrid and standalone native runtimes are instances of the one protocol and inherit its safety and exits. |
| `Current.abort_after_permit`, `Current.reap_after_permit`, `Current.reap_releases_unknown` | `Session` | Counterexample. In the current row machine an abort or reap is accepted after the promotion permission, and a reap releases a session whose outcome is unknown. |
| `Today.reap_strands_bytes`, `Today.abort_after_permit_strands_bytes`, `Today.reap_leaks_staging`, `Today.aborted_keeps_key` | `Counterexample` | Counterexample. The current shape strands promoted bytes with no catalogue record, leaks the staging object, and leaves an aborted session holding the final key. |

## Publication (`Hub.Publish`)

| Theorem | Module | Statement |
| --- | --- | --- |
| `land_only_at_observed`, `one_writer_per_generation` | `Authority` | A store accepts a write only at the observed placement under the observed generation: a surface never has two writers. |
| `fenced_pending_lands_nothing`, `superseded_write_refused`, `ticket_blocks_promotion` | `Authority` | Once an unconfirmed generation's fence is recorded nothing lands until a writer is confirmed; an older generation's write is refused; a write in flight blocks promotion. |
| `can_become_ready`, `can_remove` | `Authority` | Exit. A pending or failed authority row can always be reconciled to ready or removed. |
| `unfenced_confirm_two_writers` | `Authority` | Counterexample. Confirming without the fence lets a write land at the old writer and at the new one. |
| `sealed_exact`, `sealed_frozen`, `begin_fences_earlier_tokens`, `retry_exact` | `Manifest` | A sealed session admitted exactly its manifest and never changes; a new begin fences earlier tokens; a retried chunk is accepted only if it matches its receipt. |
| `can_seal`, `can_end` | `Manifest` | Exit. |
| `commit_installs_everywhere`, `head_complete` | `Invariant` | The commit step leaves the publication the head with every declared object on every required placement and its pointers installed there. |
| `served_pointers_are_head`, `pending_not_served` | `Invariant` | A placement that serves mutable paths physically holds the head's pointers and has no pointer write in transit. |
| `no_ready_non_head`, `head_moves_only_by_commit`, `commit_replay_is_noop`, `stale_sibling_refused` | `Invariant` | A ready publication is the head, only commit moves the head, a replayed commit changes nothing, and a publication whose parent is not the head cannot commit. |
| `one_pointer_phase`, `slot_blocks_others`, `expired_holder_refused` | `Invariant` | One publication writes pointers at a time, at any clock reading, and a holder that recovery failed is fenced. |
| `failed_keeps_serving`, `restore_reinstates`, `failure_leaves_no_trace` | `Invariant` | Failing a publication leaves the head served, restores the pointers it overwrote, and leaves no watermark naming it. |
| `can_retire` | `Liveness` | Exit. Every publication that is not the head reaches `retired` by Hub-only steps, from any state. |
| `lapsing_slot_two_pointer_phases`, `abort_without_restore_strands_placement`, `ready_without_flip_is_overtaken`, `no_reaper_stuck` | `Counterexample` | Counterexample. A slot that lapses by clock, an abort that restores nothing, `ready` and the head flip in two transactions, and no deadline each reach a broken or stuck registry. |
| `only_install_changes_index`, `two_builders_one_winner`, `generation_monotone`, `floor_monotone` | `Index` | Only a verified install changes the index; of two installs naming one generation one wins; generation and roster floor never go backward. |
| `can_refresh` | `Index` | Exit. |
| `unfenced_install_goes_backward` | `Index` | Counterexample. Without the generation and head checks a slow builder replaces a newer index with an older one. |
| `one_complete_per_release`, `pointer_set_once` | `Snapshot` | A release has one complete artifact snapshot, and its pointer never changes once set. |
| `frontier_never_regresses`, `frontier_attested`, `advance_one_winner` | `Channel` | Over any interleaving of both producers a channel's frontier never moves to an older release, is always attested by the verified index, and of two advances from one row version one wins. |
| `unsynchronized_ledger_goes_below_floor` | `Channel` | Counterexample. A second writer without the floor check leaves the frontier under the floor. |
| `ledger_linear`, `ledger_gap_free`, `timestamp_committed`, `timestamps_gap_free` | `Release` | The channel ledger neither forks nor skips, and every timestamp version belongs to a committed publication. |
| `early_timestamp_burns_version` | `Release` | Counterexample. A timestamp recorded before commit leaves a version consumed by a failed publication. |
| `releasing_never_pruned`, `releasing_only_forward`, `released_is_public_and_indexed` | `Staged` | A releasing stage is never pruned and only moves forward; a released stage is committed and indexed. |
| `releasing_can_release`, `can_be_removed` | `Staged` | Exit. |
| `pruned_releasing_loses_release` | `Staged` | Counterexample. Pruning a releasing stage deletes the record of a public release. |
| `catalogued_has_bytes`, `nothing_left_behind`, `takeover_fences_scheduler`, `unknown_blocks_everything` | `Mirror` | A catalogued object has its bytes, a removed import leaves no stage object, a superseded scheduler is fenced, and an unknown outcome blocks both progress and abort until settled. |
| `can_clear_row`, `can_delete_registry` | `Mirror` | Exit. No mirror import row blocks registry deletion forever. |
| `no_abort_stuck` | `Mirror` | Counterexample. Without abort, a row with stale pins stays admitted in every run. |

## Control plane (`Hub.Control`)

| Theorem | Module | Statement |
| --- | --- | --- |
| `stale_refused`, `recreate_changes_token`, `create_identity_fresh` | `Version` | A replaced version token is refused, a resource recreated under one key has a different token, and a create needs an identity no resource ever had. |
| `store_changes_only_as_planned`, `commit_is_what_was_reviewed` | `PlanInvariant` | Resources change only by a reserved plan's stored change, and, given a collision-free digest, that change is the one whose hash the client confirmed. |
| `applied_at_most_once`, `applied_has_effect`, `open_plan_has_no_effect` | `PlanInvariant` | A plan has at most one effect, and applied status and the effect exist together or not at all. |
| `plan_retry_returns_original`, `commit_retry_reads_result`, `other_key_refused` | `PlanInvariant` | A repeated plan request returns the original plan, a repeated commit returns the recorded result, and any other apply key is refused forever. |
| `stale_commit_refused`, `expired_never_applies` | `PlanInvariant` | A commit that no longer fits the resource's token is refused, and a plan whose expiry was recorded never applies. |
| `plan_can_apply`, `open_plan_can_expire`, `plan_can_be_removed` | `PlanInvariant` | Exit. |
| `child_by_current_claim`, `reclaim_fences_children`, `advance_fences_children` | `Operation` | A child action is accepted only from the current claim of a running operation at the target's current generation. |
| `acted_after_prerequisites`, `second_retry_refused`, `mutation_key_once` | `Operation` | An operation acts only after its prerequisites succeeded, a failed operation has at most one successor, and a cancel or retry key is used once. |
| `can_cancel`, `running_can_exit`, `terminal_can_be_pruned` | `Operation` | Exit. Every operation, including a pin job whose worker died, has an exit. |
| `head_is_published`, `publish_moves_head`, `rotation_coexists` | `RevisionInvariant` | The head names a published revision, publish moves the head and clears the observation in one step, and the previous head stays published. |
| `dependents_published`, `enabled_route_has_pin`, `referenced_not_removable`, `prune_removes_only_unused` | `RevisionInvariant` | Every dependent references a published revision, an enabled route holds its pin, and neither the head nor a referenced revision can be revoked or pruned. |
| `unreferenced_can_be_pruned`, `dependent_can_detach`, `staged_can_publish` | `RevisionInvariant` | Exit. |
| `one_event_per_mutation`, `audit_exactly_once`, `deliveries_once` | `OutboxInvariant` | Every committed mutation has exactly one outbox event and one audit record, and no (webhook, event) pair has two delivery rows. |
| `read_changes_nothing`, `pending_can_settle` | `OutboxInvariant` | An audit read writes nothing, and every pending event can settle whatever else is in the queue. |
| `post_ends_before_reclaim`, `batch_fits` | `Webhook` | Under the posting rule every POST ends before any worker within the skew bound can reclaim the row. |
| `replay_expires`, `retimed_replay_refused`, `bodyOnly_replay_forever` | `Webhook` | A timestamped signature bounds replay to the tolerance; a body-only signature verifies forever. |
| `stale_ack_refused`, `deleted_webhook_inert`, `claimed_can_exit` | `Webhook` | A reclaimed worker's outcome is refused, a deleted webhook's deliveries accept only termination, and every delivery has an exit. |
| `unbounded_batch_overlaps` | `Webhook` | Counterexample. A hundred rows under one 30 second lease are still being posted at expiry. |
| `conservation`, `never_over_cap`, `released_once`, `pair_cannot_exceed` | `Quota` | A meter's usage equals the sum of its live charges and never exceeds its cap; a charge is released once; of two charges that do not fit together the second is refused. |
| `reservation_can_be_reaped`, `charge_can_be_released` | `Quota` | Exit. |
| `revert_is_a_change`, `revert_only_latest`, `log_append_only` | `Config` | A revert is an ordinary versioned change back to the old value, and only the change-set that produced the current version can be reverted. |
| `acceptsLedger_iff`, `writes_open_once` | `Cutover` | The accepted cutover ledgers are exactly the success, rollback, and failed-closed sequences, and writes open once. |
| `record_unchanged`, `cited_not_prunable`, `prune_respects_retention` | `Audit` | An audit record never changes, and a prune removes only uncited records past retention. |
| `RevisionOnly.replacement_accepts_old_plan` | `Counterexample` | Counterexample. With a version token that is the revision number alone, a plan for a deleted resource applies to its replacement. |
| `SplitApply.reserved_forever_after_crash`, `DoubleApply.same_key_applies_twice` | `Counterexample` | Counterexample. Reserve, mutate, and complete in separate transactions leave a plan reserved forever after a crash, or apply one key twice. |
| `StartTimeLease.stale_write_lands_last` | `Counterexample` | Counterexample. An operation lease on its start time with unfenced child writes lets a superseded controller write last. |
| `UncheckedPublish.published_but_not_head`, `UncheckedPin.enabled_without_pin`, `UncheckedOutbox.mutation_without_event` | `Counterexample` | Counterexample. An unchecked statement leaves a revision published while the head is elsewhere, a route enabled with no pin, or a mutation with no event. |
| `HeadOfLine.blocked_forever`, `BestEffortAudit.record_lost_forever`, `CheckThenAct.cap_exceeded` | `Counterexample` | Counterexample. A drainer that stops at the first failure blocks the queue forever, a best-effort audit write loses a record, and a cap read in one statement and enforced in another is exceeded. |

## Runtime (`Hub.Runtime`)

| Theorem | Module | Statement |
| --- | --- | --- |
| `admissible_multi_fenced`, `start_ok_iff` | `Topology` | Startup proceeds exactly when the deployment is admissible, and in an admissible multi-process deployment every exclusion mechanism in play is fenced. |
| `exclusion_transfers`, `private_memory_irrelevant` | `Topology` | A guard decided by durable state serializes any number of processes, whatever their private memory holds. |
| `LocalLease.two_replicas_both_inside` | `Topology` | Counterexample. An in-memory lease admits two replicas together. |
| `serving_admissible`, `serving_hybrid_paired`, `refused_stays_down` | `Startup` | A serving process passed the admissibility check, a serving hybrid native was paired with its Worker, and a refused startup never serves. |
| `can_serve` | `Startup` | Exit. An admissible configuration with a ready peer reaches serving, also after a crash. |
| `direct_refused`, `forged_refused`, `bound_to_request`, `claims_ignored` | `Ingress` | A request without an envelope or with an untrusted signer is refused; an accepted envelope binds this deployment, method, path, and body; client-supplied headers change nothing. |
| `mutation_once`, `replayed_mutation_refused`, `nonces_can_be_forgotten` | `Ingress` | Each mutating envelope is handled at most once, and its nonce can eventually be forgotten. |
| `upstream_once`, `crash_sends_nothing`, `rows_can_be_forgotten` | `Egress` | At most one upstream request is sent per nonce, a crash after admission sends nothing, and rows can be forgotten. |
| `validate_ok_iff`, `validate_sound`, `key_exact`, `traversal_refused` | `WorkPlan` | The executor accepts exactly the plans that pass every check, grants only the plan's access, and addresses only the registered root followed by plain names. |
| `reply_bounded`, `mutation_never_resent`, `delete_removes_reviewed`, `delete_spares_other` | `WorkPlan` | An oversized result is an error and never a truncation, a mutation is never resent, and the executor's delete removes only the reviewed upload. |
| `accepted_exact`, `stale_refused`, `substituted_refused`, `replay_refused`, `committed_once` | `Result` | An accepted result answers the outstanding plan under the current fences; a stale, substituted, or replayed result is refused; each plan commits at most once. |
| `cursor_advances`, `complete_is_whole`, `pages_assemble` | `Result` | List pages are accepted only at the exact next cursor and assemble to the whole listing. |
| `effect_once`, `commit_once`, `resend_is_replay`, `replay_changes_nothing` | `Mutation` | A cross-boundary mutation makes one provider request and one commit per operation identifier, and a resend is answered from the receipt. |
| `can_settle` | `Mutation` | Exit. A pending mutation can always be settled. |
| `serial_execution`, `applied_once`, `takeover_fences_completion` | `Loops` | A job has at most one live claim, its effect commits at most once with its terminal record, and a superseded worker's completion is refused. |
| `redelivery_after_done_refused`, `delivery_without_record_refused`, `shutdown_is_crash` | `Loops` | A redelivered message for a finished job, or a message with no record, is refused, with no clock assumption; a graceful shutdown is a crash. |
| `complete_serves_live`, `last_copy_kept`, `remove_needs_other_copies` | `Placement` | A complete placement holds the catalogued bytes of every live object, and evict and remove are refused while it holds the last verified copy. |
| `copy_keeps_content`, `evidence_needs_claim`, `takeover_refuses_late_writes` | `Placement` | A guarded copy writes only catalogued bytes, and evidence is written only under the scan's current claim. |
| `never_stores_private`, `restricted_never_served`, `hit_is_current`, `outage_serves_only_independent` | `EdgeCache` | The shared cache never stores a private response, never serves a restricted resource, serves only the current generation, and during an origin outage serves only entries marked origin-independent. |
| `Result.can_reissue`, `Loops.execution_can_finish`, `Placement.scan_can_finish`, `Placement.drained_can_be_removed`, `EdgeCache.change_can_commit` | `Liveness` | Exit. A timed-out call can be reissued, a claimed execution finishes without its owner, a scan finishes, a drained placement can be removed, and a visibility change can commit. |
| `ingress_without_nonce_replays`, `eager_gateway_sends_twice` | `Counterexample` | Counterexample. An envelope with no nonce is replayable for its lifetime, and a gateway that forgets nonces at expiry on a fast clock sends upstream twice. |
| `unconditional_retry_deletes_replacement`, `unfenced_result_commits_stale` | `Counterexample` | Counterexample. A retried unconditional delete removes a replacement, and a result accepted without current fences commits stale evidence. |
| `completion_only_fence_runs_twice`, `early_prune_reruns`, `chain_outlives_retention` | `Counterexample` | Counterexample. A claim checked only at completion runs an effect twice, and rows created on delivery with time-based pruning rerun finished work. |
| `raw_copy_corrupts_complete` | `Counterexample` | Counterexample. An unguarded copy leaves a placement marked complete with wrong bytes. |
| `generationless_key_serves_stale`, `commit_before_adopt_serves_stale` | `Counterexample` | Counterexample. A cache key without the publication generation, or a visibility change committed before every edge adopted it, serves a response that is no longer public. |

## Lifecycle (`Hub.Lifecycle`)

| Theorem | Module | Statement |
| --- | --- | --- |
| `lineage_adopts_older`, `admit_adopt_iff`, `admit_refuses_without_plan` | `Schema` | A database created by an earlier release is adopted by every later release that can still migrate from its generation, and every refusal precedes any write. |
| `legacy_strands`, `legacy_forward_dead` | `Schema` | Counterexample. The rule "stored identity, which embeds the generation, must equal the binary's" refuses every database an earlier release created and makes the forward-upgrade branch unreachable. |
| `commits_in_range` | `SchemaInvariant` | Every committed transaction saw a schema row its binary serves. Exact, with no clock. |
| `registered_never_excluded`, `row_monotone_run` | `SchemaInvariant` | No migration excludes a registered replica, the lineage never changes, and the generation never decreases. |
| `finish_applies_whole_script`, `scripts_recorded_once` | `SchemaInvariant` | A script is recorded only when the database has applied exactly its statements, after any number of crashes, and is recorded once. |
| `upgrade_reachable`, `upgrade_within_window`, `initialize_reachable` | `SchemaInvariant` | Exit. An admitted binary can always bring the database to its newest generation and serve, from any crash point; admission never strands a database. |
| `excluded_replica_still_serving`, `unguarded_commit_out_of_range`, `unsafe_replay_applies_twice` | `SchemaInvariant` | Counterexample. A replica that only checked at startup keeps serving a schema it cannot serve, commits out of range without the commit guard, and a script that is not replay-safe applies a statement twice. |
| `negotiate_agreed`, `negotiate_complete` | `Versions` | Work is issued only at a version both sides speak with every needed capability advertised, and is issued when one exists. |
| `withdrawn_family_fails_closed`, `other_families_unaffected` | `Versions` | When a peer stops speaking a family no operation of that family is issued, and every other family is decided as before. |
| `conditional_never_unconditional`, `legacy_rejects_issued`, `fresh_delete_requires_version` | `Versions` | A current executor never deletes unconditionally, an executor without the version member rejects every current delete, and a fresh delete with a null condition is rejected. |
| `inflight_understood`, `delivery_understood`, `never_empty` | `Versions` | Every plan in flight is accepted by every registered release, and with adjacent releases sharing a version some version can always be issued. |
| `plans_drain`, `rollout_can_proceed` | `Versions` | Exit. In-flight plans can always expire, so an adjacent release can always join. |
| `omitted_null_weakens`, `skipping_release_empties`, `join_before_expiry_strands_plan` | `Versions` | Counterexample. Omitting a null member makes an old executor delete unconditionally; skipping a release leaves no common version; joining before plans expire strands a plan. |
| `rows_decryptable`, `writer_key_held`, `retired_seals_nothing` | `SealInvariant` | Every sealed row is decryptable by every serving replica in every reachable state, and no row is sealed under a retired key. |
| `resealing_completes`, `announced_completes` | `SealInvariant` | Exit. A rotation in progress can always complete with the old key retired. |
| `early_drop_strands_row`, `unacknowledged_reseal_strands_writer`, `same_id_skips` | `SealInvariant` | Counterexample. Dropping the old key before verification, resealing before every replica acknowledged, or identifying keys by label strands a row no replica can open. |
| `FirstUse.replicas_converge`, `FirstUse.trusting_replicas_diverge` | `SealInvariant` | Replicas that insert a first-use secret and use only the value they read back converge; replicas that use their own candidate diverge. |
| `writes_never_interleave`, `writes_by_current` | `RestoreInvariant` | Admitted writes are ordered by deployment incarnation: once a newer incarnation writes, no older one does. |
| `published_never_deleted`, `collect_spares_published`, `served_objects_present` | `RestoreInvariant` | Across any restores and collections, every key whose guard records a publication is in the store. |
| `revoked_never_accepted`, `jobs_execute_once` | `RestoreInvariant` | A revoked credential is accepted by no deployment, and no job effect is performed twice. |
| `reconciled_accounts_for_store`, `reconciled_missing` | `Restore` | After reconciliation every stored object is published, garbage, or recorded untracked, and a published record whose object is absent is recorded missing and not served. |
| `restore_not_a_trap`, `can_serve` | `RestoreInvariant` | Exit. Any snapshot can be restored and the restored deployment can reach ordinary serving as the admitted writer. |
| `unfenced_restore_two_writers`, `unreconciled_restore_deletes_published`, `unsynced_restore_resurrects_credential` | `RestoreInvariant` | Counterexample. A restore without fencing has two writers, without reconciliation deletes a published object, and without the revocation log accepts a revoked credential. |

## Programs (`Hub.Programs`)

| Theorem | Statement |
| --- | --- |
| `programs_distinct`, `modelCommands_distinct`, `allCommands_distinct` | No program name and no command name is listed twice. |
| `vectors_known`, `vectors_distinct`, `every_command_covered` | A program lists only known commands, each once, and every command is reproduced by some program. |
| `every_program_specified`, `shared_apart`, `modules_distinct` | Every program names at least one module, a shared module is listed by no program, and a program lists each module once. |
| `one_visible_writer` | Exactly one program, the object guard, may make a visible change to a managed object key. |
| `one_lease_signer` | Exactly one program, the lease issuer, may sign execution leases. |
| `sql_committers` | Only the Hub service and the database host may commit to the database. |
| `no_registry_signer` | No program of the Hub's own deployment may sign as a registry maintainer; only the client can, with its user's own keys. |
| `worker_decides_nothing` | The edge Worker can neither commit to the database, sign a lease, nor unseal a database secret. |
| `ledger_isolated` | The authority ledger holds no database, provider, or signing capability. |
