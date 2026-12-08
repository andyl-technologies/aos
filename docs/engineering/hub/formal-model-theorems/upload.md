# Formal model theorems: Direct upload

This page is part of [What is proved](README.md), which explains how to
read it. It covers `Hub.Upload`: a client sends bytes straight to a staging
upload under short-lived capabilities, and the service verifies them, promotes
them to the final key through that key's guard, and commits the session row.
The central claims are that a committed session's final key holds exactly the
admitted bytes, that commit and abort exclude each other, that every session
ends with nothing left behind, and that no client capability can write a final
key, all of them across any number of database restores. Start reading the
Lean from [`Hub.Upload`](../../../../formal/hub/Hub/Upload.lean), whose opening
comment carries the area's module map and reading order.

Names inside a namespace are written with it (`Inv.reach`, `Local.init`,
`Today.aborted_keeps_key`). Several modules declare a theorem of the same
name (`session_can_finish`, `committed_holds_admitted`, `Inv.reach`); the
module column says which one is meant.

## Modules

### Root

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Upload` | The root of the area. It imports every module below, and its opening comment is the module map and reading order. | None; the root declares nothing. |

### The protocol around one final key

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Upload.Session` | The timing constants and their validity, and the session row of `direct_upload_sessions` as a state machine: its phases, the compare-and-swap on `resource_version` that every transition performs, and the accounting that travels with the row. It also defines `Current`, the row machine the code has today. | `one_winner`, `stale_refused`, `Row.after_bumps`: every transition names and advances the version, so of two prepared against one reading the second is refused. `promoting_exits`, `permit_fences_abort`: from the promoting phase only commit and rollback are accepted, and no abort or reap. `unknown_needs_settlement`: a row whose abort outcome is unknown leaves that phase only by a settlement. `quota_settles_once`, `commit_excludes_abort`: the quota is settled in the step that makes the row terminal, and no row is both committed and aborted. `grant_dead_at_reap`: when the reaper's clock says a session is due, the provider's clock already refuses every capability issued for it. |
| `Hub.Upload.Reservation` | The facts about the final key's guard (`Hub.Effect`) that the upload protocol needs on top of the guard's own invariant: what a receipt proves about the bytes at the key, and where a receipt comes from. | `Holds.apply`, `record_holds`: once a receipt's bytes hold at the key, every later guard step keeps the claim. `record_origin`, `receipt_origin`: a receipt records the intent that was pending, with its bytes. `object_kept`: only a landing request changes what the key holds. |
| `Hub.Upload.Complete` | The whole protocol around one final key: every session that targets it, each with its row, journal, and staging object; the key's guard; and the reservation that gives one session at a time the right to promote. The guard's check that the row is `promoting` is one atomic step here. | `promoteOp_injective`, `promoteOp_even`: distinct sessions have distinct promotion operations, none of them a legacy writer's. `evidenceGuards_backed`: every cross-store condition is backed. `Config.standard_valid`: the deployed constants are valid. |
| `Hub.Upload.Local` | `Local`, the part of the invariant about one session alone: how its row, its journal, and its staging object agree. | `Local.verified_closed`: a verified session that is not winding down has a closed staging object with exactly the admitted bytes. `Local.disposed_accounted`: a disposed staging object is gone or recorded as a leak, with no removal outstanding. `Local.row`, `Local.admit`: admission and every row transition keep it. |
| `Hub.Upload.Invariant` | `Inv`, what holds of one final key and all its sessions: every session satisfies `Local`, the guard satisfies its own invariant, and sessions are tied to the guard's reservation, intent, and receipts. | `Inv.reach`: the invariant holds in every reachable state. `Inv.guardStep`, `Inv.sql`, `Inv.reserve`: the cases of its preservation. `row_reach`: a session row moves only by admission and row transitions. |
| `Hub.Upload.Safety` | The safety theorems of `Hub.Upload.Complete`, each a consequence of the invariant. | `committed_holds_admitted`, `commit_by_own_promotion`: a committed session's admitted bytes are at the final key at the incarnation in its receipt, and the commit needed the guard's stored receipt for this session's promotion. `abort_side_never_promoted`, `abort_side_cannot_land`: an aborting or aborted session's promotion did not land and cannot. `aborted_leaves_nothing`, `committed_accounting`: what a terminal session has released. `upload_touches_only_staging`, `final_changes_only_by_guard`, `landing_is_reserved_promotion`: a client changes only its open staging object, and a promotion that lands is the holder's. `promotion_dispatched_once`, `answered_promotion_refused`, `sql_replay_refused`: no promotion is sent twice and replays are refused. |
| `Hub.Upload.Liveness` | The exits of `Hub.Upload.Complete`: from every state that satisfies the invariant some run reaches the goal, a crashed broker being an actor that takes no further step. | `session_can_finish`, `session_ends_clean`: every admitted session can reach a terminal row with nothing left behind. `promoting_can_resolve`, `aborting_can_abort`, `live_can_abort`: the exit of each live phase. `key_can_be_freed`, `later_session_can_reserve`: the final key can always be freed and reserved by another session. |
| `Hub.Upload.Denial` | The two refusal reasons of `Hub.Upload.Complete` that no run produces, so an implementation that reports one has found a corrupted store and not a client error. | `stagingRemoved_unreachable`, `promotionPending_unreachable`: no step of a reachable state is refused for either reason. `Tracked.reach`: the fact about removal effects that the first rests on. |

### The promotion permission

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Upload.Token` | The promotion permission as a signed token: the row's `permit` transaction signs session, row version, final key, bytes, and expiry, and the guard begins a promotion on a token it verifies without reading the row. It defines issue, reissue, foreign tokens, and the guard's check. | `promoteGuards_backed`: every condition of the guard's turn is backed. `check_iff`: the executable check accepts exactly the allowed steps. |
| `Hub.Upload.TokenInvariant` | That the token loses nothing: with an unforgeable signature every state the token protocol reaches is a state of `Hub.Upload.Complete`, so the safety theorems hold with separate actors. | `refines`, `reach_base`, `inv`: every step is a step, or no step, of the one-key protocol, and that protocol's invariant holds. `forged_refused`, `wrongKey_refused`, `unreserved_refused`, `expired_refused`, `replayed_refused`: a token that fails a check does not promote, and no second token is accepted for a session. `abort_side_token_dead`, `rollback_settled_first`: a token that outlives a rollback is dead. `landing_needs_token`, `promotion_begins_by_token`: a request that can still land belongs to a promotion with a recorded token for the admitted bytes. `row_guard_agree`: the row, the guard's receipt, and the recorded token never disagree. |
| `Hub.Upload.TokenLiveness` | The converse: every run of `Hub.Upload.Complete` from a reachable state is matched by a run of the token protocol, so every exit is kept. | `lift`, `canReach_lift`: whatever the atomic protocol can reach, the token protocol can reach. `session_can_finish`, `key_can_be_freed`, `later_session_can_reserve`: the exits, in the token protocol. `recorded_has_outcome`: a promoting row with a recorded token and no pending intent has its receipt at the guard. |
| `Hub.Upload.TokenRefusal` | That the guard's own rule never refuses a token that passes the five token conditions, so the refusal `Refusal.guard` cannot occur. | `guard_refusal_unreachable`: no step of a reachable state is refused with that reason. `fresh_token_begins`: with the reservation held and no token recorded, the guard's rule accepts the promotion. `Free.reach`: the two facts behind it hold in every reachable state. |
| `Hub.Upload.Keys` | One copy of the token protocol at every final key, as a product, with the headline theorems stated once for the whole. | `reach_key`, `canReach_key`: at every key the product reaches only states of the protocol and keeps its exits. `committed_holds_admitted`, `outcomes_exclusive`, `landing_needs_token`, `aborted_leaves_nothing`: the safety headlines at every key. `session_can_finish`, `later_session_can_reserve`: the exits at every key. |

### The parts of the protocol

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Upload.Journal` | The upload journal, a single-writer store per upload: its turn clock, the effect ledger, the granted and reported parts, and the freeze, abort, and settled markers. | `mutation_once`, `pending_mutation_refused`: a mutation is attempted at most once. `one_outcome`, `settled_quiet`: at most one outcome is recorded, and a settled journal has no pending mutation. `part_content_fixed`, `freeze_needs_reports`: a granted part's checksum and length never change, and a manifest is frozen only if it matches the reported tags. `resolve_clamps`, `resolve_refuses`, `floor_monotone`: the turn clock clamps a small regression, refuses a large one, and never goes backwards. |
| `Hub.Upload.Staging` | What a delegated part capability can do, and what the Hub believes about the staged bytes at a qualified and at an unqualified provider. | `issued_only_parts`, `never_final`, `never_lifecycle`, `other_session`: a capability authorizes only an in-time upload of its own part at its own session's staging key. `issued_ends_with_admission`: it is refused at or after the admission's expiry. `verify_iff`, `late_part_caught`, `verified_then_copied`: verification succeeds exactly for the admitted content, and at a qualified provider the bytes copied are the bytes verified. |
| `Hub.Upload.Lifecycle` | The staging upload's own protocol: the create effect with an unknown outcome, per-part grants and reports, late part requests, the freeze, close, removal, the leak record, and the sweep that reclaims a leak. It defines `Setup.Safe`: the provider is qualified, or the journal waits out every capability. | `guards_backed`: every guard is backed. `check_iff`: the executable check accepts exactly the allowed steps. |
| `Hub.Upload.LifecycleInvariant` | The invariant of the staging upload at a qualified provider or under the fail-closed rule, and its consequences. | `Inv.reach`: the invariant holds in every reachable state. `unknown_create_blocks`, `create_settled_before_end`: a pending create blocks grants, cleanup, the leak record, and the end. `accounted`: an ended session's staging upload is gone or recorded as a leak. `verified_is_staged`, `late_part_harmless`: the completed object is the one verified, and a late part leaves a completed or removed upload as it was. `grant_needs_created`, `changed_content_refused`, `frozen_refuses_parts`: parts are granted only for a created upload, bound to their checksum, and not after the freeze. `live_bytes_kept`, `sweep_spares_live`: no removal reaches a live or frozen session's staging upload. `failClosed_refuses_early`, `failClosed_after_wait`: the fail-closed rule refuses the unqualified runs and still completes. |
| `Hub.Upload.LifecycleLiveness` | The two exits of the staging lifecycle: winding a session down, and reclaiming a recorded leak. | `next_progress`: the winding-down program's step is allowed and lowers the rank. `can_end`: every reachable state can reach the end of the session. `leak_reclaimable`: every recorded leak of an ended session can be reclaimed. `ended_stays_accounted`: an ended session's staging upload stays gone or on record through reclamation. |
| `Hub.Upload.Cleanup` | The journal's cleanup alarm: `evaluateCleanupAlarm`, the deadline arithmetic as the journal computes it today, and `decideCleanup`, the specified decision, which deletes only an admissible journal and otherwise asks again. | `decide_delete_iff`, `decide_never_erases`: the specified decision deletes exactly when the deadline has passed and deletion is admissible, never with a pending effect or without the settled marker. `decide_retry_positive`, `alarm_deletes_when_due`: an inadmissible journal is asked again after a positive delay, and an admissible one is deleted at its deadline. `alarm_delete_allowed`, `journal_becomes_admissible`: the decision's deletion is a step the protocol allows, and every admitted session can reach it. |
| `Hub.Upload.Reaper` | The expiry reaper: phase one claims a due session by a compare-and-swap and only starts the abort, phase two finalizes with evidence; the round-robin cursor over a fixed set; and cleanup as a durable job (`Hub.Job`). | `claim_one_winner`, `stale_claim_refused`: of two replicas claiming one session, one is refused. `claim_holds_slot`: a claim releases nothing. `promoting_not_claimed`, `unknown_not_claimed`: sessions the reaper must leave alone. `finalize_needs_evidence`: phase two needs the staging disposition settled and the reservation released. `visited_within`: every candidate of a fixed ring is inspected within a bounded number of sweeps. `cleanup_reclaim_fences`, `cleanup_recorded_once`: the cleanup job inherits the durable job's fence and its single result. |
| `Hub.Upload.Fairness` | The reaper's cursor while sessions keep arriving: the scan is in expiry order, in passes with a fixed horizon, and an arrival joins the next pass. The module's own bound stands in for a fairness theory; it does not use `Hub.Fair`. | `every_due_session_inspected`, `due_within`: a due session at place i of the expiry order is inspected within ceil(pass / budget) + i / budget + 1 sweeps whatever arrives or leaves. `inspected_within`, `sweep_progress`, `arrive_within`, `leave_within`: the bound is kept by arrivals and departures and lowered by every sweep. `arrival_sorts_last`: a session admitted after another became due expires later than it. `bound_within`: the bound the reference executable prints is a bound. |

### Restores and runtimes

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Upload.Restore` | One session and its final key under database restores: the row is put back to a backup's, while the guard's book, the journal, and the provider stay as they were. The guard's book is the truth and the row follows it. | `Inv.reach`: the invariant holds across any number of restores. `restore_keeps_guard`: a restore changes the row and nothing else. `committed_agrees`, `aborted_agrees`: a terminal row and the book agree on the bytes. `final_named_by_token`: the final key holds only bytes named by a signed token. `journal_follows_guard`: the settled marker says committed exactly when the book does. `aborted_refuses_commit`, `stored_refuses_abort`: a restored row cannot settle against the book. |
| `Hub.Upload.RestoreReconcile` | The reconciler, the program that brings a restored row back into agreement with the book, and the release of a reservation whose session the database forgot. | `next_progress`: at rest the reconciler has nothing to do; otherwise its step is allowed and lowers the rank. `reconcile_converges`, `rest_agrees`: from every reachable state it reaches rest, where row and book agree. `forgotten_released`: a reservation held for a forgotten session can be released. `restored_commit_adopted`: a row restored to before its commit ends committed again. `guards_backed`: every guard is backed. |
| `Hub.Upload.RestoreGuard` | The restore model's book defined as a function of the state `Hub.Effect` really has, plus the reservation and the closure records, with every guard step, the guard's own database restore included, shown to be a move of that book. | `standing_restore`: a database restore does not change a promotion's standing. `standing_step`: every guard step leaves the standing, begins it, answers it for the same bytes, or retires the receipt. `Tidy.step`, `book_step`: under the rule that a record is marked terminal only for a closed book, the book moves only from open to pending and from pending to stored or refused. `book_promote`, `book_land`, `book_fail`: those moves are the restore model's own. |
| `Hub.Upload.Native` | The hybrid and the standalone native runtime as one protocol: a native transaction is a short fixed sequence of steps of `Hub.Upload.Complete`. | `Native.refines`, `Native.single`: every native transaction is a run of the protocol, and every step is a native transaction. `Runtime.reach`, `Runtime.inv`: both runtimes reach only states of the one protocol, with its invariant. `Runtime.landing_reserved`: in either runtime the final path is written only by the guard for the reserved, promoting session. `Runtime.session_can_finish`: in either runtime every admitted session can end. |
| `Hub.Upload.Runtimes` | Native transactions over any protocol, and both runtimes for the token, restore, and staging lifecycle protocols. | `Atomic.tx_refines`, `Atomic.tx_single`, `Atomic.tx_canReach`: a transaction is a run of its protocol and every step is a transaction, so every run and exit is kept. `Token.runtime_base`, `Token.runtime_landing_needs_token`: the token headlines in either runtime. `Token.native_reap_refused`: the native reaper's finalize, replayed against a pending promotion, is refused at every step. `Restore.runtime_inv`, `Restore.runtime_reconcile`, `Lifecycle.runtime_inv`, `Lifecycle.runtime_can_end`: the restore and lifecycle results in either runtime. |

### The whole protocol

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Upload.Whole` | The one protocol that has everything above at once: any number of sessions on any final keys, `Hub.Effect`'s state per key, the staging lifecycle and journal markers per session, rows, the slot pool, tokens, backups, and the operator's `restore`. A restore replaces the tables and hands each guard the backup's terminal marks through `Hub.Effect`'s own `restoreSql`. | `guards_backed`: every cross-store condition is backed. `check_iff`, `run_reaches`: the executable check accepts exactly the allowed steps and a replay takes only steps of the protocol. `Setup.standard_valid`: the deployed setup is valid. |
| `Hub.Upload.WholeBook` | A promotion's standing and a session's book read from the guard's own storage, and the moves a book can make (`Moves`, `Later`). | `stand_restore`, `stand_step`: a database restore does not change a promotion's standing, and a guard step only begins it, answers it for the same bytes, or retires the receipt. `book_step`: under the closing rule a guard step moves a book only forwards. `Moves.facts`, `Moves.later`: a move keeps what was recorded at the final key and keeps a closed book as it is. `released_origin`: a released receipt is released for a terminal caller record. |
| `Hub.Upload.WholeDesk` | `Core`, the part of the invariant about the guards alone: `Hub.Effect`'s state at each key, the reservation, the closure records, and the recorded tokens. Nothing in it reads a session row. | `Core.init`, `Core.step`: the guard facts hold initially and after every step. `Core.guardStep`, `Core.closeBook`: a guard step under the closing rule and the closing of a book keep them. `Core.final_holds`: whatever a book records at the final key, the bytes hold at that incarnation. |
| `Hub.Upload.WholeTokens` | `Tokens`, who may write a final key, and the theorem that every step of the whole protocol moves every book only forwards. | `book_moves`: every step, a restore included, moves every book only forwards. `Tokens.init`, `Tokens.step`: the writer facts hold initially and after every step. `Tokens.pending_book`: a session whose promotion is pending has a pending book. `later_step`: every step keeps what a row's agreement with its book needs. |
| `Hub.Upload.WholeInvariant` | The invariant that survives a restore: `Agree` (rows and backups against the book, the journal against the guard), `Pool` (the slots), and `Inv`, which joins them to `Core` and `Tokens`. A row, live or in a backup, may lag its book and never contradicts it. | `Inv.reach`, `Inv.step`, `Inv.along`: the invariant holds in every reachable state and along every run, restores included. `Ok.mono`: a row that agrees with a book agrees with every later book. `Agree.step`, `Pool.step`: the agreement and the pool's conservation are kept by every step. `ok_adopted`: an adoption leaves the row in agreement. |
| `Hub.Upload.WholeSafety` | The headline theorems over the whole protocol, and the strict refusals that answer the counterexamples to its two weaker rules and to a forgeable scheme. | `committed_has_object`, `backup_committed_has_object`: a committed row, live or in a backup, has its bytes at the final key. `stored_accounted`: a stored promotion has a row that can commit it, an orphan record, or the step that makes one. `one_writer`, `holder_unique`, `book_holds_owner`: one writer per key. `slots_conserved`, `terminal_slot_released`, `slot_returned_once`: the pool's accounting. `settled_staging_accounted`, `aborted_staging_accounted`: staging is gone or recorded as a leak once the journal is settled. `stored_refuses_abort`, `gaveUp_refuses_commit`, `journal_follows_guard`: the row and the journal cannot contradict the book. `restore_keeps_guards`: a restore changes no book, journal, staging upload, or token. `strict_keeps_stored`, `strict_refuses_row_release`, `unforgeable_refuses_unsigned`: the protocol's own rules refuse the three counterexample runs. |
| `Hub.Upload.WholeLiveness` | The run by which every session ends from every state satisfying the invariant: a terminal row, its slot returned, its book closed, no reservation, and its journal settled. | `session_can_finish`, `can_finish`: every session of every reachable state can end. `settle_pending`: a pending promotion can be answered. `commit_path`, `to_aborting`, `abort_closed`, `abort_open`: the legs of the program. `finished_staging_accounted`: at the end the staging upload is gone or on record as a leak. `forgotten_can_release`: a book whose session the database forgot can be closed. |
| `Hub.Upload.WholeRefine` | How the smaller models relate to the whole: `Hub.Effect` and `Hub.Upload.Lifecycle` are projections, and `Hub.Upload.Complete`, `Hub.Upload.Token`, and `Hub.Upload.Keys` are not. | `guard_refines`, `reach_guard`: each key's guard takes only steps of the per-key guard. `life_refines`, `reach_life`: each session's staging state takes only steps of the lifecycle. `part_content_bound`, `late_part_harmless`: two lifecycle theorems at every session of the whole. `restored_row_lags`, `never_created_ends`: the two reachable states that have no counterpart in the one-key protocol. |
| `Hub.Upload.WholeRestore` | That `Hub.Upload.Restore` is a projection of the whole, by proof: at every session of every key, each step of the whole is a step of the restore model or changes nothing that model sees. | `restore_refines`, `reach_restore`: the step and the reachable-state forms. `restore_inv`: the restore model's invariant holds of every projection. `reconciler_converges`: at every session the restore model's reconciler brings the projection to rest. `Signed.reach`: a promoting row, live or in a backup, has a signed token for its bytes. `guard_view`: a guard step is the restore model's promote, land, or fail, or nothing, at each session of its key. |
| `Hub.Upload.WholeNative` | The standalone native runtime that conforms to the whole protocol: it keeps `Hub.Effect`'s ledger per final key in its database, takes the same steps, and may group row-only steps into one transaction, never with a provider request inside. | `native_refines`, `native_single`: every native transaction is a run of the whole protocol and every step is a native transaction. `runtime_reach`, `runtime_inv`: both runtimes reach only states of the whole, with its invariant. `runtime_committed_has_object`, `runtime_one_writer`: the safety headlines in either runtime. `reap_mid_promotion_refused`, `unpermitted_promotion_refused`: no reaper step is accepted while the promotion is pending, and a promotion without a permission is refused. |

### What the code does today

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Upload.Counterexample` | `Today`, a small model of the direct-upload protocol as the code has it, with exactly the features that matter for the findings. Each of its theorems is a run that ends in a state the specified protocol excludes; they are listed under [Counterexamples](#counterexamples). | `Today.run_star`: a list of accepted steps is a run of today's protocol. |

## Composition and refinement

`Hub.Upload.Whole` is the area's one composite machine. Its state embeds the
state of the per-key guard (`Hub.Effect`) at every final key and the state of
`Hub.Upload.Lifecycle` at every session, so those two are projections by
construction. `Hub.Upload.Restore` is a projection by proof, with the book
that model takes as a datum read from the real guard. The invariant of the
whole is `Inv` in `Hub.Upload.WholeInvariant`, assembled from `Core`
(`Hub.Upload.WholeDesk`), `Tokens` (`Hub.Upload.WholeTokens`), `Agree`, and
`Pool`.

`Hub.Upload.Complete`, `Hub.Upload.Token`, and `Hub.Upload.Keys` are not
projections of the whole, for two reasons that are each a theorem. A restore
puts back a row that is behind its book, which the one-key invariant forbids
(`restored_row_lags`), and a session can end aborted with no staging upload
ever created, which the one-key protocol cannot express
(`never_created_ends`). What those models carried is therefore proved of the
whole directly in `Hub.Upload.WholeSafety` and `Hub.Upload.WholeLiveness`.
Among themselves the smaller models are joined by refinement: the token
protocol refines the one-key protocol and lifts its runs, and the product over
keys refines the token protocol at every key.

The journal (`Hub.Upload.Journal`), the cleanup alarm (`Hub.Upload.Cleanup`),
the reaper's schedule (`Hub.Upload.Reaper`, `Hub.Upload.Fairness`), and the
capability kernel (`Hub.Upload.Staging`) are separate models. The whole has
the journal's settled marker and deletion tombstone and the reaper's row
transition, not the journal's ledger or the reaper's cursor.

| Theorem | Module | Statement |
| --- | --- | --- |
| `guard_refines`, `reach_guard` | `Hub.Upload.WholeRefine` | Every step of the whole is, at each final key, a step of the per-key guard or leaves that guard untouched, so each key's guard is a reachable guard state and every guard theorem holds of it. |
| `life_refines`, `reach_life` | `Hub.Upload.WholeRefine` | Every step of the whole is, at each session, a step of the staging lifecycle or leaves it untouched, so each session's staging state is a reachable lifecycle state. |
| `restore_refines`, `reach_restore` | `Hub.Upload.WholeRestore` | Every step of the whole is, at each session, a step of the restore model or changes nothing it sees, so every reachable state projects session by session onto a reachable state of the restore model. |
| `restore_inv`, `reconciler_converges` | `Hub.Upload.WholeRestore` | The restore model's invariant holds of every projection, and its reconciler brings every projection to rest. |
| `restored_row_lags` | `Hub.Upload.WholeRefine` | The whole reaches a state where the book says stored and the row is `staged_verified`, which no reachable state of the one-key protocol matches. |
| `never_created_ends` | `Hub.Upload.WholeRefine` | The whole reaches an aborted session with no staging upload, no removal, and no leak, because nothing was created. |
| `refines`, `reach_base` | `Hub.Upload.TokenInvariant` | Every step of the token protocol is a step, or no step, of the one-key protocol, so every state it reaches is a state of that protocol. |
| `lift`, `canReach_lift` | `Hub.Upload.TokenLiveness` | Every run of the one-key protocol from a reachable state is matched by a run of the token protocol that ends in the same stores. |
| `reach_key`, `canReach_key` | `Hub.Upload.Keys` | At every key the product over keys reaches only states of the token protocol, and an exit at one key is an exit of the product. |
| `book_step`, `book_promote`, `book_land`, `book_fail` | `Hub.Upload.RestoreGuard` | The restore model's book, read from the real guard state, moves under a guard step only as the restore model's promote, land, and fail move it. |
| `Native.refines`, `Runtime.reach` | `Hub.Upload.Native` | Every native transaction is a run of the one-key protocol, so both runtimes reach only its states. |
| `Atomic.tx_refines`, `Atomic.tx_reach` | `Hub.Upload.Runtimes` | For any protocol, a transaction made of allowed steps is a run of it, and so is a run of transactions. |
| `native_refines`, `runtime_reach` | `Hub.Upload.WholeNative` | Every native transaction is a run of the whole protocol, so both runtimes reach only states of the whole. |

## Exits

No exit in this area is stated under a fairness hypothesis. Each is a
reachability statement, or a bound counted in sweeps that holds for every
schedule of arrivals and departures.

| Theorem | Module | Statement |
| --- | --- | --- |
| `session_can_finish`, `forgotten_can_release` | `Hub.Upload.WholeLiveness` | Exit. From every reachable state of the whole protocol, restores included, every session with a row can reach a terminal row with its slot returned, its book closed, and its journal settled; a book whose session the database forgot can be closed. |
| `settle_pending` | `Hub.Upload.WholeLiveness` | Exit. A pending promotion can always be answered. |
| `runtime_session_can_finish`, `runtime_unknown_settles` | `Hub.Upload.WholeNative` | Exit. In either runtime every session can end and a pending promotion can be answered. |
| `reconciler_converges` | `Hub.Upload.WholeRestore` | Exit. At every session of the whole, the reconciler brings the row back into agreement with the book. |
| `session_can_finish`, `session_ends_clean` | `Hub.Upload.Liveness` | Exit. In the one-key protocol every admitted session can reach a terminal row with nothing left behind, from every state including `promoting`, `abort_unknown`, and any state a crashed broker leaves. |
| `promoting_can_resolve`, `aborting_can_abort`, `live_can_abort`, `terminal_can_finish` | `Hub.Upload.Liveness` | Exit. A `promoting` session can reach `committed` or `abort_pending`; an aborting session can reach `aborted`; a live session can be aborted; a terminal session can settle and delete its journal. |
| `key_can_be_freed`, `later_session_can_reserve` | `Hub.Upload.Liveness` | Exit. The final key's reservation can always be released and taken by another session. |
| `session_can_finish`, `key_can_be_freed`, `later_session_can_reserve` | `Hub.Upload.TokenLiveness` | Exit. The same three exits in the token protocol, where no step reads two stores. |
| `session_can_finish`, `later_session_can_reserve` | `Hub.Upload.Keys` | Exit. The same exits at every key of the product. |
| `Runtime.session_can_finish` | `Hub.Upload.Native` | Exit. In either runtime of the one-key protocol every admitted session can end. |
| `Token.runtime_session_can_finish`, `Restore.runtime_reconcile`, `Lifecycle.runtime_can_end`, `Lifecycle.runtime_leak_reclaimable` | `Hub.Upload.Runtimes` | Exit. In either runtime the token protocol's sessions can end, the reconciler reaches rest, a staging upload can be wound down, and a leak can be reclaimed. |
| `reconcile_converges`, `forgotten_released` | `Hub.Upload.RestoreReconcile` | Exit. From every reachable state of the restore model the reconciler reaches rest, and a reservation held for a forgotten session can be released. |
| `can_end`, `leak_reclaimable` | `Hub.Upload.LifecycleLiveness` | Exit. Every reachable state of the staging lifecycle can reach the end of the session, and every recorded leak of an ended session can be reclaimed. |
| `journal_becomes_admissible` | `Hub.Upload.Cleanup` | Exit. Every admitted session can reach a journal whose deletion the cleanup alarm admits. |
| `cleanup_can_exit` | `Hub.Upload.Reaper` | Exit. The cleanup job inherits the durable job's exit. |
| `visited_within` | `Hub.Upload.Reaper` | Timed. For a fixed set of candidates, the one at position `index` of the ring is inspected no later than `index / budget` sweeps from now. |
| `every_due_session_inspected`, `inspected_within` | `Hub.Upload.Fairness` | Timed. A due session at place `i` of the expiry order is inspected within `ceil(pass / budget) + i / budget + 1` sweeps of any schedule of arrivals, departures, and sweeps. |

## Counterexamples

| Theorem | Module | Statement |
| --- | --- | --- |
| `Current.abort_after_permit` | `Hub.Upload.Session` | Today's row machine, where issuing the permission does not advance the version: an abort prepared before the permission was issued is accepted after it. |
| `Current.reap_after_permit` | `Hub.Upload.Session` | Today's row machine, with no `promoting` latch: the reaper makes a row terminal while its promotion permission is out. |
| `Current.reap_releases_unknown` | `Hub.Upload.Session` | Today's row machine: the reaper makes an `abort_unknown` row terminal and releases its slot. |
| `Today.reap_strands_bytes` | `Hub.Upload.Counterexample` | A reap during an in-flight promotion leaves the promoted bytes at the final key with the session aborted. |
| `Today.abort_after_permit_strands_bytes` | `Hub.Upload.Counterexample` | A client abort after the permission was issued does the same. |
| `Today.reap_leaks_staging` | `Hub.Upload.Counterexample` | A reap frees the slot and leaves the staging object, unrecorded. |
| `Today.aborted_holder_reachable`, `Today.aborted_keeps_key` | `Hub.Upload.Counterexample` | With release only on acknowledgement, a session aborts while holding the key's reservation; the reservation is then never released and no later session obtains the key. |
| `deadline_alone_erases_fence` | `Hub.Upload.Cleanup` | The deadline arithmetic alone deletes a journal that still has a pending effect, where the specified decision does not. |
| `fromStart_misses` | `Hub.Upload.Reaper` | A sweep that restarts from the first candidate, as after losing the cursor, never inspects a position at or beyond the budget. |
| `roundRobin_starves`, `flood_avoids` | `Hub.Upload.Fairness` | Under the round-robin rule, with sessions becoming due ahead of the cursor as fast as a sweep inspects them, a session behind the cursor is never inspected, for any number of sweeps. |
| `unqualified_corrupts` | `Hub.Upload.Staging` | At a provider that accepts a part after the upload was completed, a late part changes the object after it was verified. |
| `unqualified_part_resurrects`, `unqualified_part_corrupts` | `Hub.Upload.LifecycleInvariant` | Without the qualification and without the wait, a late part request brings back a removed staging upload or changes a completed one. |
| `forgeable_promotes_unpermitted`, `unforgeable_refuses_same_run` | `Hub.Upload.TokenInvariant` | With a forgeable signature the guard promotes a session that was never permitted and then aborts; with an unforgeable one the same run refuses the token and leaves nothing pending. |
| `rowOnly_release_strands_bytes` | `Hub.Upload.RestoreReconcile` | Releasing the reservation on the row's word alone, after a restore put the row back, aborts a session whose bytes are at the final key. |
| `early_finish_forgets` | `Hub.Upload.RestoreGuard` | Marking a promotion's caller record terminal on the row's word, before the book is closed, lets a stored promotion vanish from the guard. |
| `early_finish_forgets` | `Hub.Upload.WholeSafety` | The same weaker finishing rule in the whole protocol: the receipt is retired, a restore brings back a `promoting` row, and the key holds bytes the book no longer knows. |
| `row_release_strands_bytes` | `Hub.Upload.WholeSafety` | The weaker release rule in the whole protocol: a restored row releases the reservation and aborts while its bytes are at the final key. |
| `forgeable_promotes_unsigned` | `Hub.Upload.WholeSafety` | With a forgeable scheme the whole protocol promotes a token nobody signed. |
