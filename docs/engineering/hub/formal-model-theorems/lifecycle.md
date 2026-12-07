# Formal model theorems: Lifecycle

This page is part of [What is proved](README.md), which explains how to
read it. It covers `Hub.Lifecycle`: what happens to one deployment over its
life, as its schema is upgraded, two releases run side by side, its sealing
key is rotated, it is backed up, and it is restored from a backup that is
older than the world around it. The central claim is that no row a party
outside the database compares against is installed by a restore as the
backup has it, so a restored deployment cannot act with authority it lost,
and that every one of these operations can be finished from wherever it was
interrupted. Start reading the Lean from
[`Hub.Lifecycle`](../../../../formal/hub/Hub/Lifecycle.lean), whose opening
comment carries the area's module map and reading order.

## Modules

### Shared

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Lifecycle` | The area root. It imports every module of the area and its opening comment gives the reading order, the one idea behind restore, and the headline theorems by question. | None; the root declares nothing. |
| `Hub.Lifecycle.Trace` | What every lifecycle protocol shares: the first-failure reason of an ordered list of conditions, the step relation of a protocol, a replay that stops at the first refusal, a trace that skips refused steps, and boolean runs for counterexamples. | `star_project`: a run of a machine built from several protocols is a run of each of them. `trace_reaches`, `run_star`: a trace ends in a reachable state, and a list of permitted events is a run. |

### Schema

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Lifecycle.Schema` | The schema row (lineage, generation, the minimum binary generation that may serve, and a per-script ledger), admission of a database by a binary, and the migration, registration, and commit steps under one session-scoped lock. | `admit_adopt_iff`: a database is adopted exactly when it has the binary's lineage, is not older than the binary can migrate from, and has not been migrated past the binary. `lineage_adopts_older`: a database created by an earlier release is adopted by every later release that can still migrate from it. `admit_refuses_without_plan`: a refused database has an empty plan. `legacy_strands`, `legacy_forward_dead`: the rule that compares an identity embedding the generation refuses every database an earlier release created, and its forward-migration branch never runs. |
| `Hub.Lifecycle.SchemaInvariant` | The inductive invariant of the schema protocol over every interleaving of replicas, migrators, evictions, and crashes, with its exits and counterexamples. | `commits_in_range`: no replica commits against a schema row its binary does not serve. `registered_never_excluded`: no migration excludes a registered replica. `finish_applies_whole_script`, `scripts_recorded_once`: a recorded script has exactly its statements applied, and no generation is recorded twice. `work_is_fresh`: open work began within the re-check interval of a successful check. `row_monotone_run`: lineage never changes, and generation and the minimum never decrease. `adjacent_start_unblocked`: replicas at the current generation never block the next script. |
| `Hub.Lifecycle.Ledger` | Migration on an engine whose schema statements commit one at a time and cannot be rolled back: a ledger table and row created first, then each statement probed, executed if its effect is absent, and recorded. | `statements_apply_once`: no statement is executed twice, with no replay-safety assumption on scripts. `finished_scripts_applied`: every statement of a finished script was executed. `resumes_from_any_crash`: a migrator reaches the target generation from every state the invariant allows. `pruning_keeps_ledger`: pruning history rows changes nothing a migrator reads. |
| `Hub.Lifecycle.Registration` | How a registration ends (an eviction mark, then a lapse on the registry's clock), the replica's own view of its lease, the transaction deadline, and the wait before the floor is raised, with the timing inequalities these need. | `Timing.standard_valid`: the specified constants satisfy the inequalities. `near_iff_agree`: the bound used is the skew bound of the clock module. `renewed_in_time`: a replica that renews on schedule, even missing one heartbeat, may always begin work. |
| `Hub.Lifecycle.RegistrationInvariant` | The invariant tying each replica's local facts to the registry, over every interleaving, crash, lost acknowledgement, and pair of clock readings within the skew bound. | `commit_iff_timely`: the commit guard and the deadline agree, so no abort is forced by a contracting step. `raise_excludes_only_stopped`: when the floor is raised, a replica below it cannot begin work and has no transaction within its deadline. `lapsed_replica_stopped`, `unregistered_cannot_begin`: a replica whose row is gone cannot begin work. `commits_supported`: every commit compared a floor its binary met. |
| `Hub.Lifecycle.Fleet` | The schema machine and the registration machine run as one machine over a pair of states: each fleet step is a step of one part or one step of each taken together. | `commits_in_range`: every commit saw a schema row its binary serves. `schema_guard_implies_floor`: a commit the schema row's guard accepts meets the registration floor. `start_excludes_only_stopped`: the minimum version never moves past a replica that can still commit. `schema_reach`, `registration_reach`: every fleet run is a run of each part. |

### Versions

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Lifecycle.Versions` | Negotiation of a protocol version per operation from two advertisements, reading a message under a closed schema, the required version member of a delete request, and the rollout protocol of registered releases and plans in flight. | `negotiate_agreed`, `negotiate_complete`: an agreed version is spoken by both sides with every needed capability advertised, and one is agreed whenever that is possible. `withdrawn_family_fails_closed`, `other_families_unaffected`: withdrawing a family stops its operations and no others. `parse_accepted`: a message is read only under its own version's schema. `legacy_rejects_issued`, `conditional_never_unconditional`: an executor without the version member rejects every current delete, and one with it never deletes unconditionally. `inflight_understood`, `never_empty`: every plan in flight is accepted by every registered release, and the registered releases always share a version. |

### Keys

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Lifecycle.Seal` | The rotation record (stable, announced, resealing), sealed rows, replicas with keyrings, and membership and acknowledgement rows, with the rotation steps and their check. | `Rotation.active_mem_needed`, `Rotation.needed_sub_named`: the key writers seal under is one the record needs, and every needed key is named by the record. |
| `Hub.Lifecycle.SealInvariant` | The rotation invariant, its exits and counterexamples, the comparison of label identifiers with identifiers derived from key material, and first-use initialization of a generated secret. | `rows_decryptable`: every sealed row is decryptable by every serving replica. `writer_key_held`: the key a writer seals under is held by every serving replica. `retired_seals_nothing`: no row is sealed under a retired key. `dropped_key_unneeded`: a key a replica may drop is not needed. `derived_id_exact`: with derived identifiers the skip check skips only rows already under the new key. `FirstUse.first_value_wins`, `FirstUse.replicas_converge`: a stored first-use value is never replaced and any two replicas use the same value. |
| `Hub.Lifecycle.Prune` | When an entry of the revocation log may be pruned (an epoch and a horizon), and when a superseded key may leave the keyring and its retired record be forgotten, with retained backups in the state. | `Revocation.revoked_never_accepted`: a credential ever revoked is accepted by no database or restored backup, pruned or not, with no clock assumption. `Revocation.pruned_expired_everywhere`: a pruned entry's credential had expired on every clock within the skew bound. `Keys.rows_decryptable`, `Keys.archives_decryptable`: every row of the database and of every retained backup is under a key on the keyring. `Keys.forgotten_unreferenced`: a forgotten rotation record names a key nothing uses. |

### Restore

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Lifecycle.Restore` | SQL images per deployment incarnation, the external authority (admitted incarnation, per-key publication guards, revocation log, job receipts), the object store, snapshots, and the pure reconcile rule for objects. | `reconciled_accounts_for_store`: after reconciliation every stored object is published, garbage, or recorded untracked. `reconciled_missing`: a published record whose object is absent is recorded missing and not served. `reconciled_garbage_unpublished`: a surviving garbage row has no publication on its guard. |
| `Hub.Lifecycle.RestoreInvariant` | The restore invariant over every interleaving of writes, captures, restores of any snapshot, and operator actions, with the replaced deployment still running. | `published_never_deleted`: every key whose guard records a publication is in the store. `writes_never_interleave`, `writes_by_current`: admitted writes are ordered by incarnation and none is by a newer incarnation than the admitted one. `revoked_never_accepted`: a credential in the revocation log is accepted by no deployment. `jobs_execute_once`: no job effect is performed twice. `collect_spares_published`: collection is never allowed on a published key. |
| `Hub.Lifecycle.Reconcile` | Reconciling mode extended to every class of reference a database holds to something outside it: objects, publications and the pointer, upload sessions and guards, deletion jobs and receipts, quota charges, and schema generation. | `reconciled_serves_guards`: after reconciliation the published records are exactly the guards' publications. `reconciled_withdrawn_not_served`: a publication withdrawn after the backup is not served again. `reconciled_sessions_guarded`, `reconciled_jobs_unfinished`, `reconciled_charges_inventory`: surviving sessions have open guards, surviving jobs have no receipt, and charges are the inventory. |
| `Hub.Lifecycle.ReconcileInvariant` | The restore theorems over the extended state, for every interleaving of uploads, publications, pointer moves, deletion jobs, backups, restores, migrations, and operator actions. | `published_never_deleted`, `pointer_never_dangles`: a published key is stored and the pointer names a stored, published object. `served_is_published`: ordinary serving serves exactly the guards' publications. `deletions_execute_once`: no deletion is performed twice across restores. `sessions_match_guards`, `quota_matches_inventory`, `serving_schema_current`: in ordinary serving sessions match guards, charges match the store, and the schema is at the binary's generation. `restore_refuses_unsupported`: a backup outside the schema range is never installed. |
| `Hub.Lifecycle.Backup` | Verification of an archive before a restore, the schema range of backups a binary can restore, and the retention catalogue with its coverage rule. | `verify_ok_iff`: an archive is accepted exactly when every check holds. `unsigned_refused`, `tampered_refused`, `too_old_refused`, `too_new_refused`: the individual refusals. `intermediate_release_bridges`: a backup taken under an intermediate release is in range of a later release that can migrate from it. `Catalogue.coverage_kept`: once a restorable archive exists, one exists in every later state. |

### Counters across a restore

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Lifecycle.Floor` | The rule for any counter compared by a party outside the database: on restore it is set above every value handed out, from a ceiling reserved outside SQL or from the deployment incarnation carried in the value. | `values_never_repeat`: no value is handed out twice, across any restores. `ceiling_is_floor`, `restore_passes_used`: the ceiling bounds every value used, and after a restore the counter is past all of them. `Stamp.encode_newer_incarnation`, `Stamp.encode_floor`: a value stamped with a later incarnation is above every value of an earlier one. |
| `Hub.Lifecycle.RestoreLease` | The lease of the coordination area with a restore step: the holder is cleared and the generation raised to a floor. Generic over actor and resource types. | `writers_exclusive`: all writes under one generation are by one actor with one token, across restores. `restore_fences_holders`: no token granted before a floored restore is the holder's again or carried by a later write. `Sound.reach`: the lease invariant and numbered tokens hold in every state reachable with floored restores. `acquire_needs_only_expiry`: the freshness guard never refuses an acquisition. |
| `Hub.Lifecycle.RestoreEpoch` | The epoch fence of the coordination area with a restore step: the epoch is set strictly above a floor. Generic over the fenced system. | `applied_plans_valid`: every plan applied, across any restores, was valid for the resource at that moment. `epoch_grows`: the epoch never decreases. `restore_fences_captures`, `restore_fences_compared_mutations`: a capture or compared mutation from before a floored restore never passes afterwards. |
| `Hub.Lifecycle.RestoreJob` | The job table of the coordination area with capture and restore: the table carries the deployment incarnation and an owner step presents a ticket of incarnation and claim number. | `results_recorded_once`: a job's result is recorded at most once, across restores. `incarnation_grows`: the incarnation never decreases. `restore_fences_owners`: an owner step carrying a ticket issued before a restore is never accepted. |

### Restore as one step

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Lifecycle.RestoreSystem` | One machine holding the reconcile state, a lease, an epoch-fenced resource, and a job table, with one capture and one restore step that treats all of them; and variants whose restore leaves one coordination row as the backup has it. | `restore_fences_all`: after the one restore step, every lease grant, collector capture, and job ticket from before it is refused along any continuation. `served_is_published`, `published_never_deleted`, `pointer_never_dangles`: nothing published is lost and nothing withdrawn is revived. `writes_never_interleave`: no two incarnations both write. `deletions_execute_once`, `results_recorded_once`: completed work is not redone. `writers_exclusive`, `applied_plans_valid`: the lease and epoch theorems hold of the whole. |

## Composition and refinement

The area has two composite machines, each built from machines that are also
proved on their own. Neither is a composite of the whole area: the schema
fleet and the one-step restore are separate, and versions, key rotation,
pruning, and the backup catalogue are separate protocols.

`Hub.Lifecycle.Fleet` pairs the schema machine with the registration
machine. A fleet step is allowed when each of its parts is allowed, so every
fleet run projects to a run of each part and the parts' theorems hold of the
fleet. `Linked` is the invariant that makes the two views one: a replica's
registered generation is its binary's newest generation, and the
registration floor is at most the schema row's minimum.

`Hub.Lifecycle.RestoreSystem` holds the data of `Hub.Lifecycle.Reconcile`
and one instance each of `Hub.Lifecycle.RestoreLease`,
`Hub.Lifecycle.RestoreEpoch`, and `Hub.Lifecycle.RestoreJob`. A part's own
capture or restore is not a step of it: a backup is taken and installed
whole. Its `Linked` invariant says every backup holds an image of every
part and the job table's incarnation is never ahead of the authority's.

| Theorem | Module | Statement |
| --- | --- | --- |
| `schema_step`, `schema_reach` | `Hub.Lifecycle.Fleet` | Every step and every run of the fleet is a step or run of the schema machine, or leaves it alone. |
| `registration_step`, `registration_reach` | `Hub.Lifecycle.Fleet` | Every step and every run of the fleet is a step or run of the registration machine, or leaves it alone. |
| `Linked.reach` | `Hub.Lifecycle.Fleet` | In every reachable fleet state a replica's registered generation is its binary's newest, and the registration floor is at most the schema row's minimum. |
| `commits_meet_floor`, `registered_never_excluded` | `Hub.Lifecycle.Fleet` | The parts' statements restated of the fleet: every commit met the floor it compared, and every registration row names a generation the schema still serves. |
| `data_reach`, `lease_reach`, `epoch_reach`, `jobs_reach` | `Hub.Lifecycle.RestoreSystem` | Every run of the one-step restore machine is a run of the reconcile machine, the restorable lease, the restorable epoch, and the restorable job table. |
| `Linked.reach` | `Hub.Lifecycle.RestoreSystem` | In every reachable state every backup holds an image of every part, and the job table's incarnation is never ahead of the authority's. |
| `star_project` | `Hub.Lifecycle.Trace` | The projection lemma both composites use: when every step of a machine is a step of a part or leaves the part alone, a run of the machine is a run of the part. |

## Exits

| Theorem | Module | Statement |
| --- | --- | --- |
| `upgrade_within_window` | `Hub.Lifecycle.SchemaInvariant` | Exit. With a valid catalogue, an admitted binary can bring the database to its newest generation and serve, evicting nobody, when no pending script excludes a registered replica. |
| `upgrade_reachable` | `Hub.Lifecycle.SchemaInvariant` | Exit. With a valid catalogue, the same with no condition on registrations, by evicting them first: admission never strands a database, wherever a previous migrator crashed. |
| `initialize_reachable` | `Hub.Lifecycle.SchemaInvariant` | Exit. An empty database can always be initialized and served, wherever an earlier initialization crashed. |
| `resumes_from_any_crash` | `Hub.Lifecycle.Ledger` | Exit. From every state the ledger invariant allows (empty database, ledger table without a row, between any two statements, executed and not recorded) a migrator reaches the target generation with no reset. |
| `row_can_lapse` | `Hub.Lifecycle.RegistrationInvariant` | Exit. Every registration row, evicted or not, can be removed once time passes its expiry. |
| `floor_can_rise` | `Hub.Lifecycle.RegistrationInvariant` | Exit. Once no registration row is below the new floor, the floor can be raised after the wait. |
| `rollout_can_proceed` | `Hub.Lifecycle.Versions` | Exit. A release within one release of every registered one can always join: the plans in flight expire and nothing else stands in its way. |
| `resealing_completes`, `announced_completes` | `Hub.Lifecycle.SealInvariant` | Exit. A rotation that is announced or resealing can always finish with the new key stable and the old key retired, from any crash point. |
| `FirstUse.can_obtain` | `Hub.Lifecycle.SealInvariant` | Exit. Any replica can always obtain the first-use value. |
| `Revocation.entry_can_be_pruned` | `Hub.Lifecycle.Prune` | Exit. Every revocation log entry can be pruned once the clock passes its expiry by the skew bound. |
| `Keys.backups_can_expire`, `Keys.key_can_be_dropped` | `Hub.Lifecycle.Prune` | Exit. Every retained backup can expire, and every superseded key can then leave the keyring. |
| `can_serve`, `restore_not_a_trap` | `Hub.Lifecycle.RestoreInvariant` | Exit. Any snapshot can be restored, and the restored deployment can reach ordinary serving as the one incarnation the authority admits. |
| `job_can_finish` | `Hub.Lifecycle.ReconcileInvariant` | Exit. Every deletion job can be finished. |
| `reconciling_can_serve`, `can_serve`, `restore_not_a_trap` | `Hub.Lifecycle.ReconcileInvariant` | Exit. A backup within the binary's schema range can be restored, migrated, reconciled, and brought to ordinary serving as the one admitted writer. |
| `verified_restores` | `Hub.Lifecycle.Backup` | Exit. A verified archive can be restored and the restored deployment can reach ordinary serving. |
| `Catalogue.can_cover` | `Hub.Lifecycle.Backup` | Exit. From any reachable catalogue state a restorable archive can be made by taking a backup and drilling it. |
| `can_bump` | `Hub.Lifecycle.Floor` | Exit. From any state the counter can be advanced; a restore or an exhausted block never stops it for good. |
| `restored_reacquirable` | `Hub.Lifecycle.RestoreLease` | Exit. A restored lease can be acquired by any actor at once. |
| `restored_collector_can_apply` | `Hub.Lifecycle.RestoreEpoch` | Exit. After a restore a collector can capture, plan, and apply. |
| `restored_claimed_can_exit` | `Hub.Lifecycle.RestoreJob` | Exit. A job the backup holds as claimed reaches a terminal phase after the restore, without its fenced owner and without an operator. |
| `reconciling_can_serve`, `can_serve`, `restore_not_a_trap` | `Hub.Lifecycle.RestoreSystem` | Exit. Any backup within the schema range can be restored by the one step, with the values in use as floors, and the machine reaches ordinary serving under the new incarnation with the lease free and the job table carrying that incarnation. |

No theorem of this area is stated under a fairness hypothesis or as a timed
bound. The joined schema and registration machine has no exit theorem of its
own; its exits are those of its parts.

## Counterexamples

| Theorem | Module | Statement |
| --- | --- | --- |
| `legacy_strands` | `Hub.Lifecycle.Schema` | Admission by an identity that embeds the generation: every database created by an earlier release is refused. |
| `excluded_replica_still_serving` | `Hub.Lifecycle.SchemaInvariant` | A replica that checks the schema only at startup: after an eviction and a contracting script it is still serving, with work open, against a schema its binary does not understand. |
| `unguarded_commit_out_of_range` | `Hub.Lifecycle.SchemaInvariant` | The schema guard on commit dropped: that replica commits against the excluding schema. |
| `unsafe_replay_applies_twice` | `Hub.Lifecycle.SchemaInvariant` | Statements that are not replay-safe: a crash makes the resumed script apply a statement twice. |
| `unprobed_resume_applies_twice` | `Hub.Lifecycle.Ledger` | The probe dropped: a crash between execute and record makes the next migrator execute the statement again. |
| `Legacy.interrupted_initialization_strands` | `Hub.Lifecycle.Ledger` | The version stamped only after every script, with no ledger row before: a crash after the first statement leaves a database admission refuses and nothing can finish. |
| `eviction_by_delete_lets_floor_pass` | `Hub.Lifecycle.RegistrationInvariant` | Eviction deletes the row: the floor passes a replica that may still begin work. |
| `no_wait_forces_abort` | `Hub.Lifecycle.RegistrationInvariant` | The wait before a raise dropped: a transaction within its deadline belongs to a binary below the floor, and only the commit guard stops it. |
| `omitted_null_weakens` | `Hub.Lifecycle.Versions` | The issuer omits the version member when it is null: an executor from before the member existed deletes unconditionally. |
| `skipping_release_empties` | `Hub.Lifecycle.Versions` | The window guard on joining dropped: after a release two ahead joins, the registered releases share no version. |
| `join_before_expiry_strands_plan` | `Hub.Lifecycle.Versions` | The in-flight guard on joining dropped: a plan is delivered to a release that cannot read it. |
| `early_drop_strands_row` | `Hub.Lifecycle.SealInvariant` | A replica may drop the old key before the rotation is verified: a serving replica holds a row it cannot decrypt. |
| `unacknowledged_reseal_strands_writer` | `Hub.Lifecycle.SealInvariant` | Resealing begins without every acknowledgement: a writer seals under a key a serving replica lacks. |
| `same_id_skips` | `Hub.Lifecycle.SealInvariant` | Key identifiers are labels and two keys share one: the skip check passes over a row the new key cannot open. |
| `FirstUse.trusting_replicas_diverge` | `Hub.Lifecycle.SealInvariant` | Replicas use their own candidate without reading back: two replicas end with different values. |
| `Revocation.prune_without_horizon_revalidates` | `Hub.Lifecycle.Prune` | A sync that removes only what the log lists: a credential revoked and pruned is accepted from a restored backup. |
| `Keys.early_drop_strands_backup` | `Hub.Lifecycle.Prune` | A key dropped when only the live rows are resealed: a restored backup holds a row nobody can open. |
| `unfenced_restore_two_writers` | `Hub.Lifecycle.RestoreInvariant` | The incarnation fence dropped: the restored deployment and the one it replaces both write. |
| `unreconciled_restore_deletes_published` | `Hub.Lifecycle.RestoreInvariant` | Reconciliation dropped: the restored deployment collects an object published after the capture. |
| `unsynced_restore_resurrects_credential` | `Hub.Lifecycle.RestoreInvariant` | The revocation sync dropped: a credential revoked after the capture is accepted again. |
| `unreconciled_restore_dangles_pointer` | `Hub.Lifecycle.ReconcileInvariant` | Fenced but not reconciled: a restored image's deletion job deletes the object the pointer names. |
| `sql_led_reconcile_revives_withdrawn` | `Hub.Lifecycle.ReconcileInvariant` | A reconcile rule that re-asserts the image's published records: a publication withdrawn after the backup is served again. |
| `Catalogue.prune_any_loses_coverage` | `Hub.Lifecycle.Backup` | A sweep by age alone: the last restorable archive is deleted. |
| `unfloored_restore_repeats` | `Hub.Lifecycle.Floor` | A restore that installs the image's counter: a value is handed out twice. |
| `unfloored_restore_regrants` | `Hub.Lifecycle.RestoreLease` | A restore that installs the backup's lease row: a generation is granted to two actors and both commit under it. |
| `unfloored_restore_applies_stale_plan` | `Hub.Lifecycle.RestoreEpoch` | A restore that installs the backup's epoch: a plan computed before the restore deletes a referenced object. |
| `unstamped_restore_reissues_claim` | `Hub.Lifecycle.RestoreJob` | A restore that keeps the incarnation: a claim number is issued to two workers and the first worker's completion lands on the second worker's claim. |
| `lease_unfloored_regrants` | `Hub.Lifecycle.RestoreSystem` | The one-step restore with the lease left as the backup has it: the data is reconciled and the other rows floored, and a generation is still granted twice. |
| `epoch_unfloored_applies_stale_plan` | `Hub.Lifecycle.RestoreSystem` | The one-step restore with the epoch left as the backup has it: a stale plan is still applied. |
| `jobs_unstamped_reissue_claim` | `Hub.Lifecycle.RestoreSystem` | The one-step restore with the job table left unstamped: a claim is still issued twice. |
