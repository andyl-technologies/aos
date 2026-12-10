# Formal model theorems: Storage authority

This page is part of [What is proved](README.md), which explains how to
read it. It covers `Hub.Authority`: the durable stores that decide whether
work may be sent to one bucket or prefix (the SQL admission rows, the ledger
outside the database, the lease issuer's journal, and each object key's
verifier floor), first one at a time and then as one system. Its central
claim is that the issuer never signs for a publication the ledger has not
recorded, that revoking an authority stops provider calls by a recorded
cutoff, and that no crash, restore, or prune leaves the stores unable to
agree again. Start reading the Lean from
[`Hub.Authority`](../../../../formal/hub/Hub/Authority.lean), whose opening
comment carries the area's module map and reading order.

## Modules

### Root

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Authority` | The area root: the design in brief, the reading order, the table of what each record keeps for ever and what may go, and the guarantees in short. It imports every module of the area. | None; the root declares nothing. |

### The parts

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Authority.Timing` | The area's constants (lease lifetime, clock uncertainty, dispatch pause, control request lifetime, future allowance) and what a clock reading is: a value with its qualified uncertainty, used through its earliest and latest bounds. | `Timing.standard_valid`: the deployed constants satisfy every requirement. `Timing.standard_skew_within_deployment`: the skew the lease profile implies is within the deployment's bound. `Reading.qualified_agree`: two qualified readings of one instant respect the skew bound. `request_not_from_future`: a request stamped by a sender whose clock agrees with the receiver's is never refused as coming from the future. |
| `Hub.Authority.Admission` | The SQL admission rows: a chain of reviewed revisions (admitted, blocked, or retired) with the decide, acknowledge, and adopt transactions, and the one question the rest of the Hub may ask, whether admission is usable against a fresh ledger watermark. | `usable_iff`, `usable_needs_fresh`: admission is usable exactly when the head is admitted and the fresh watermark, the head, and the acknowledgement agree. `decide_clears_ack`, `adopt_clears_ack`: a new head clears the acknowledgement. `retired_terminal`: no decision is accepted once the head is retired. `one_revision_per_generation`, `acked_is_head`: one revision per generation, and an acknowledgement names the current head. |
| `Hub.Authority.Ledger` | The ledger outside the database: one immutable receipt per generation, a head, and permanent reservations of names; the judgement of a publish, a deny from a watermark, and a replay. | `publish_recorded`: a publication is recorded only as the exact successor of the head. `deny_recorded`: a denial is recorded only from the exact observed head, upwards, never as an admission, never across a fork. `receipts_immutable`, `reservations_permanent`: a receipt or reservation, once recorded, is in every later state. `no_fork`: a generation recorded now can never later hold a different receipt. `admitted_never_jumps`: a recorded admission is the head's exact successor. `retired_terminal`: a retired ledger never changes. |
| `Hub.Authority.Issuer` | The lease issuer's journal as pure transitions (publication, denied gap, issue, install), each returning the journal it expects and the journal that replaces it, and the cutoff: the largest expiry ever issued plus the dispatch pause. | `issue_spec`: an issued lease names the journal's epoch, carries the next sequence, expires within the lifetime and the evidence, and is counted in the largest expiry. `denied_refuses_issue`: a blocked or retired journal issues nothing. `readmit_needs_denial_and_cutoff`: an admission is accepted only from a blocked journal whose cutoff has been reached. `run_monotone`: no transition lowers the generation, sequence, largest expiry, or clock floor. `install_refuses_used`, `installInto_keeps_existing`: an empty journal is never installed for a used namespace and never replaces an existing journal. |
| `Hub.Authority.Verifier` | An object guard's durable floor for one key (newest epoch seen, largest sequence seen, whether that epoch was denied, its clock floor), lease validation against it, and the observation of a denial. | `older_never_follows_newer`: the epochs of the work a key admits never decrease, for arbitrary clocks. `older_generation_refused`, `fork_refused`, `denied_epoch_refused`, `stale_sequence_refused`: the four refusals that keep a floor from being bypassed. `denial_raises_floor`: an observed denial refuses every lease of its generation or older from then on. `lease_alone_never_deletes`, `lease_never_settles`: a lease leaves the key guard's own deletion and settlement rules untouched. |

### The parts over time

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Authority.Reconcile` | The database rows and the ledger side by side, with backups, restore of the database only, and every message deliverable at any time, stale or forged; reconciliation in the order ledger first, then the database's acknowledgement. | `restored_image_cannot_reopen`: no database image is usable while the ledger's head is not admitted. `behind_never_usable`: a database whose desired generation is not the ledger's is not usable. `ledger_never_records_older`: a receipt recorded by a step is above the head the ledger had. `ledger_receipts_immutable`: no step, restore included, removes or changes a receipt. `acked_was_recorded`: the database never holds an acknowledgement of something the ledger did not record, even after a restore. |
| `Hub.Authority.Revocation` | The issuer's journal, the leases in circulation, the guards' time checks, and provider calls over a true instant that no actor reads; the system in which bounded revocation is proved. | `dispatch_before_cutoff`: every dispatch happened strictly before the journal's cutoff. `bounded_revocation`: while the authority is denied, a dispatch is possible only strictly before the cutoff. `denied_cutoff_fixed`: while denied, no step moves the cutoff. `no_epoch_overlap`: every dispatch of an older epoch precedes the admission of every later epoch. `old_epoch_cannot_validate`: after a later epoch is admitted, no older lease passes a guard's time check. `sequence_never_reused`: two leases with one sequence number are the same lease. |
| `Hub.Authority.Lifetime` | The lifecycle of an authority's journals: reserve, install, and activate as three durable steps, key rotation, rebinding the issuer's address, and the used-namespace flag. | `used_namespace_never_installs`: an authority that starts used never has a journal installed by this protocol. `marks_never_roll_back`: once installed, the journal stays installed and its generation, sequence, and largest expiry never decrease. `rotate_keeps_history`: key rotation keeps the journal, the floors, and every earlier key. `rebind_selects_nothing_new`: a new issuer address changes neither the journal, nor any guard's floor, nor the keys. `reservation_never_transfers`: a reserved name keeps its owner. |
| `Hub.Authority.Continuation` | Attaching to a namespace (continue a retained journal, install into an unused namespace, refuse an empty journal for a used one) and the issuer's numbered clock sessions: clean shutdown and start, crash, and reviewed recovery. | `attach_continues`, `attach_keeps_cutoff`: a continued journal keeps its epoch, sequence, largest expiry, and cutoff. `used_attaches_only_retained`: a used namespace is attached only by continuing its retained journal. `sessions_separated`: every lease of an earlier session expired before any lease of a later one was issued. `admitted_after_expiry`: while admitted, every lease of an older epoch has expired. `unclean_start_refused`, `stopped_issuer_signs_nothing`: after a crash a plain start is refused and nothing is signed. `recover_beyond_recorded`: a recovery is accepted only at or beyond the ceiling and every recorded expiry. |
| `Hub.Authority.Exits` | That no state of the issuer is a trap, and the product of the authority with the per-key guards of `Hub.Effect`, in which a step moves the authority or one key and never both. | `unknown_key_blocks_no_other_key`: a key's state does not change what any other key may do. `authority_step_keeps_keys`: a step that changes the journal changes no key's guard, so a cutoff is not a drain. `step_moves_one_side`: a step of the product moves the authority or one key, never both. The exits are listed under Exits below. |

### The whole

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Authority.Control` | One control operation across the database, the ledger, and the issuer as one machine, with time, guard checks, backups, nonce-bound watermark reads, and pruning; the order ledger, then issuer, then database acknowledgement, with a crash possible between any two writes. | `issuer_step`, `issuer_run`: every step of the machine is a step of the issuer, its leases, and the guards, or leaves them alone. `recordLedger_cases`: a ledger request either changes nothing or records one receipt and its mark. `witnessed_strict`: what a fresh watermark is under the specified rules. |
| `Hub.Authority.ControlInvariant` | The invariant of the control machine and the safety that follows, in every state reachable under the specified rules, whatever crashes, is lost, is restored, or is pruned. | `signed_was_recorded`: every lease returned names a generation and decision the ledger recorded. `issuer_never_ahead`, `issuer_behind_or_agreed`: the journal is the ledger's head or strictly behind it, never on a fork. `acknowledged_was_applied`: an acknowledgement names a recorded mark the issuer has reached, in the database and in every backup. `usable_issuer_agrees`: usable admission means all three stores hold the same mark. `restored_image_not_usable`: a restored image whose head is not the ledger's head is not usable. `adopt_not_older_than_probe`, `consumed_watermark_refused`, `crash_voids_watermarks`: a watermark is no older than the operation, is good for one write, and does not survive the reconciler's crash. |
| `Hub.Authority.ControlExits` | That the control operation always completes: the ledger and the issuer cannot stay diverged, all three stores can settle, a whole denial or admission runs to its end, and everything superseded can be pruned. | `denial_applies`: when the ledger's head is a denial ahead of the issuer, the issuer can apply it in one jump. `ordered_refuses_issuer_first`, `fresh_watermark_refuses_stale_adopt`: the specified rules refuse the step each counterexample takes. The exits and counterexamples are listed below. |
| `Hub.Authority.KeyGuard` | The verifier floor and the mutation guard of `Hub.Effect` as one machine over one key: a begin validates a lease, raises the floor, and records the intent in one write; every other step is the key guard's alone. | `intent_needs_lease`: an intent appears at a key only by a begin that validated a lease. `settle_only_by_guard`: a pending intent is cleared only by the guard's acknowledgement or settlement. `pending_blocks_every_lease`: no lease begins work at a key with a pending intent. `delete_needs_reviewed_incarnation`: a deletion begins only against the reviewed, current incarnation. `mutations_never_interleave`: the epochs of the requests that take effect at a key never decrease, with no clock assumption. |
| `Hub.Authority.System` | The control machine and one key's guard together, meeting in exactly two steps (begin and dispatch); the system the `authority-system` vectors replay. | `begin_needs_issued_lease`: the key begins work only under a lease the issuer returned. `key_dispatch_before_cutoff`: the key's guard dispatches only before the cutoff. `key_epochs_recorded`, `key_mutations_recorded`: every epoch the key admitted work under, and every epoch whose request took effect, was recorded by the ledger. `key_mutations_never_interleave`: epochs' visible mutations never interleave at the key. |

### Reclamation

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Authority.Prune` | What may be removed from the ledger's receipts (anything under a bound at most the head's generation) and from the database's revisions (anything under an acknowledged head), and that removing it changes no decision either store makes. | `Ledger.prune_records_same`: a pruned ledger records a request exactly when the unpruned one does. `Ledger.prune_never_records_older`: a pruned ledger records only above its head. `Ledger.pruned_generation_refused`: a retry at a pruned generation is refused, not answered as a replay. `Ledger.prune_keeps_reservations`: pruning removes no reservation. `Admission.prune_allowed`, `Admission.prune_usable`: every database transaction and the usable answer are the same after pruning. `Admission.unacknowledged_not_prunable`: nothing is pruned while the head is unacknowledged. |
| `Hub.Authority.Reclaim` | What bounds the rest: the issuer's receipts of applied control operations, the published keys of retired signing keys, and the three records of a denial. | `prune_applied_same`, `prune_journal_same`: a pruned receipt store applies the same commands and reaches the same journal. `old_operation_never_applied`: a control operation at or below the journal's generation is never applied, receipt or no receipt. `lease_verifiable_or_expired`: every signed lease has its key published or can no longer pass a time check. `receipt_verifiable`, `current_key_kept`, `live_key_not_prunable`: what a key prune can never remove. `denial_outlives_its_flag`: after a newer lease raises the floor, leases of a denied generation are still refused. |

## Composition and refinement

The area has two composite machines and one that joins them.

`Hub.Authority.Control` is the control side: the database rows of
`Hub.Authority.Admission`, the ledger of `Hub.Authority.Ledger`, the issuer
with its leases and guard checks of `Hub.Authority.Revocation`, backups, and
pruning in one state. Its issuer part is not re-proved: every run of the
control machine projects to a run of `Hub.Authority.Revocation` under its
strict rules, so bounded revocation and epoch separation are carried over.
`Hub.Authority.KeyGuard` is the key side: `Hub.Authority.Verifier` and the
mutation guard of `Hub.Effect` over one key. `Hub.Authority.System` is the
product of the two with the two steps in which they meet, and its runs
project to runs of each side. `Hub.Authority.Reconcile` is the database and
the ledger without the issuer and with arbitrary watermarks; the control
machine is the same system with the issuer added and watermarks restricted
to freshly read ones.

Three joins are stated in prose and not as theorems. `Hub.Authority.Exits`
pairs `Hub.Authority.Revocation` with all keys of `Hub.Effect.System`
independently of `Hub.Authority.System`, which has one key. The lifecycle
steps of `Hub.Authority.Lifetime` and the attach and clock sessions of
`Hub.Authority.Continuation` are separate machines; the control machine
starts installed and has no session or attach step. The receipt store and
key record of `Hub.Authority.Reclaim` are separate machines beside the
control machine, whose own pruning covers the ledger and the database.

| Theorem | Module | Statement |
| --- | --- | --- |
| `issuer_step`, `issuer_run` | `Hub.Authority.Control` | Every run of the control machine is, on its issuer part, a run of the revocation system. |
| `bounded_revocation`, `dispatch_before_cutoff`, `no_epoch_overlap`, `old_epoch_cannot_validate`, `sequence_never_reused` | `Hub.Authority.ControlInvariant` | The revocation theorems, of the control machine: the ledger, the database, restores, and pruning cannot weaken them. |
| `acknowledged_denial_bounds_dispatch` | `Hub.Authority.ControlInvariant` | While an acknowledged denial is the issuer's newest decision, the issuer is denied and a dispatch is possible only before the cutoff. |
| `ledger_records_above_head`, `pruned_generation_never_recorded` | `Hub.Authority.ControlInvariant` | The pruning theorems, of the control machine: whatever is pruned, a newly recorded mark is above the head, and a generation at or below it is never recorded again. |
| `ledger_step`, `ledger_run` | `Hub.Authority.Reconcile` | Every step of the database and ledger together is a request to the ledger or leaves it alone. |
| `effect_step`, `verifier_step` | `Hub.Authority.KeyGuard` | Every step at a key is a step of the key's mutation guard, of the floor, of both, or of neither. |
| `control_step`, `control_run` | `Hub.Authority.System` | The system's runs are runs of the control machine. |
| `key_step`, `key_run` | `Hub.Authority.System` | The system's runs are runs of the key's guard. |
| `World.lift_authority`, `World.lift_keys` | `Hub.Authority.Exits` | Runs of the authority and runs of the keys are runs of their product. |

## Exits

Every exit of the area is a reachability statement. The area uses no
fairness hypothesis and states no timed bound on an exit; the bounds on
revocation are safety theorems and are listed under Modules.

| Theorem | Module | Statement |
| --- | --- | --- |
| `agreement_reachable` | `Hub.Authority.Reconcile` | Exit. From every reachable state of the database and the ledger, after any restore and any lost message, reconciliation can complete: by acknowledgement, by adoption of the ledger's head, or by a denial onto an empty ledger. |
| `can_block`, `can_retire` | `Hub.Authority.Exits` | Exit. An authority that is not retired can always be blocked, and can always be retired, at once. |
| `can_reopen` | `Hub.Authority.Exits` | Exit. A blocked authority can always be admitted again: the cutoff is a fixed instant, time passes, and the admission is accepted. |
| `issuance_never_deadlocks` | `Hub.Authority.Exits` | Exit. From every state that is not retired a new lease can be issued and returned, by blocking, waiting, and admitting again when the evidence has expired. |
| `issuance_despite_unknown_keys` | `Hub.Authority.Exits` | Exit. A new lease can be issued while every key stays exactly as it is. |
| `key_fence_ends` | `Hub.Authority.Exits` | Exit. Any key can clear its pending intent while the authority and every other key stay as they are. |
| `partial_install_completes` | `Hub.Authority.Lifetime` | Exit. A reserved, unused, uninstalled authority can still be installed and activated. |
| `can_serve_again` | `Hub.Authority.Continuation` | Exit. A stopped issuer, crashed or not, can always be brought back to serving. |
| `agreement_reachable` | `Hub.Authority.ControlExits` | Exit. From every reachable state of the control machine the ledger and the issuer can be brought to agreement. |
| `settle_from_agreed`, `settlement_reachable` | `Hub.Authority.ControlExits` | Exit. From every reachable state all three stores can settle on one acknowledged mark. |
| `denial_completes` | `Hub.Authority.ControlExits` | Exit. From a settled state a blocking or retiring decision can be carried through the database, the ledger, the issuer, and the acknowledgement. |
| `admission_completes` | `Hub.Authority.ControlExits` | Exit. From a settled, blocked state an admission can be carried through all three stores, waiting for the cutoff, and ends usable. |
| `reclaim_reachable` | `Hub.Authority.ControlExits` | Exit. From every reachable state a run reaches a settled state in which the ledger holds one receipt and the database one revision. |
| `retired_key_prunable` | `Hub.Authority.Reclaim` | Exit. A retired verifier key with no retained receipt can always be pruned by waiting for its largest expiry. |

## Counterexamples

| Theorem | Module | Statement |
| --- | --- | --- |
| `ack_only_reopens_after_restore` | `Hub.Authority.Reconcile` | Usable defined as "the head is admitted and acknowledged", without the fresh watermark: a restore makes it true while the ledger's head is blocked. `fresh_watermark_refuses_restore` is the same run under the specified rule. |
| `early_reopen_overlaps` | `Hub.Authority.Revocation` | No cutoff rule on re-admission: an old lease dispatches after the next epoch was admitted, so two epochs overlap. |
| `unpersisted_token_exceeds_cutoff` | `Hub.Authority.Revocation` | A token returned before the journal write is durable, then a crash: a lease is in circulation that the recorded cutoff does not cover, and a dispatch lands at or after it. |
| `floorless_accepts_older_epoch` | `Hub.Authority.Verifier` | A guard that forgets its floor on restart: a lease of generation one is admitted after work of generation three. `durable_floor_refuses_older_epoch` is the same requests against a durable floor. |
| `floorless_mutations_interleave` | `Hub.Authority.KeyGuard` | The same forgetful guard composed with the mutation guard: a request of an older epoch takes effect at the key after one of a newer epoch. `durable_floor_refuses_interleaving` is the same requests against a durable floor. |
| `blind_restart_admits_before_expiry` | `Hub.Authority.Continuation` | A crashed issuer that restarts on its own, unreviewed clock: the clock came back far ahead, the cutoff looks long past, and a new epoch is admitted while a lease of the old one is unexpired. `strict_refuses_blind_start` is the specified rule. |
| `issuer_first_forks` | `Hub.Authority.ControlExits` | The order switched off, so the issuer writes its journal first: it admits and signs a lease under a decision the ledger then records differently, the journal names a mark the ledger never recorded, and no message repairs it. |
| `stale_adopt_discards_decision` | `Hub.Authority.ControlExits` | Watermarks not bound to a read: an old watermark delivered late is adopted and replaces a reviewed, recorded, acknowledged decision in the database. |
