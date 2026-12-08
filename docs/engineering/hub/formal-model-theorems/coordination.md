# Formal model theorems: Clocks, leases, epochs, and jobs

This page is part of [What is proved](README.md), which explains how to
read it. It covers `Hub.Fair`, `Hub.Clock`, `Hub.Lease`, `Hub.Epoch`, and
`Hub.Job`: the theory of fair runs, the clock vocabulary and the deployment's
one skew bound, and the three patterns every other area instantiates (the
fenced lease, the epoch-fenced collector, and the durable job). The central
claim is that fenced safety holds for arbitrary clock readings, and that the
skew bound is needed only for effects the database cannot fence and for how
soon an exit is taken. Start reading the Lean from
[`Hub.Lease`](../../../../formal/hub/Hub/Lease.lean), whose opening comment
carries the pattern's design, what backs each guard, and its module map;
[`Hub.Epoch`](../../../../formal/hub/Hub/Epoch.lean) and
[`Hub.Job`](../../../../formal/hub/Hub/Job.lean) are the roots of the other
two patterns and are laid out the same way.

## Modules

### Fair runs

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Fair` | Infinite runs with stutters (`Run`), when an action is enabled, weak fairness (`WeaklyFair`: an action is not enabled forever without being taken), and `Eventually`. Two records of obligations, `Ranking` and `Pursuit`, turn a reachability exit into a statement about every weakly fair run; `Ranking.nat` builds the record for a measure in the natural numbers. | `Ranking.eventually`: on every run whose fair actions are all weakly fair, a position that satisfies the invariant is followed by one that satisfies the goal. `Ranking.canReach`: the same obligations give the reachability exit. `Pursuit.eventually`, `Pursuit.canReach`: the same rule and exit for an invariant kept only until the goal. `Run.reaches`, `Run.invariant`: later positions of a run are reachable from earlier ones, so an invariant carries forward. `Eventually.canReach`: an eventual goal is reachable. `weaklyFair_of_disabled`: an action disabled from some position on is weakly fair. `pairLt_wellFounded`: pairs of naturals compared first component first have no infinite descent. |

### Clocks

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Clock` | Readings of one actor's clock, the skew bound (`Skew`, `Agree`) as the one platform assumption about clocks, the three expiry tests (`expired`, `expiredForAll`, `liveForAll`), and clocks as a transition system. Its opening comment states which results need the bound. | `liveForAll_not_expired`: a holder that stops acting the bound before the expiry by its own clock has stopped before any agreeing clock considers the lease expired. `expired_stops_holder`: the same from the taker's side. `effect_lands_live`: an effect whose budget ends the bound before the expiry lands before any agreeing clock sees expiry, if it keeps to its budget. `expiredForAll_expired`: an expiry past by the bound on one clock is past on every agreeing clock. `disagreement_window`: inside the window around the expiry two agreeing clocks can answer differently. `elapse_keeps_within`: time passing for everyone keeps the bound. `advance_can_break_within`: one clock moving alone can break it, so the bound is an assumption. |
| `Hub.Clock.Deployment` | The deployment's single skew bound, `Hub.Clock.Skew.standard` (5 seconds). `Skew.Assumes` and `Skew.Establishes` are the two ways an area's own skew constant is tied to it, `Skew.Valid` lists what the bound must be smaller than in the lease, job, and settlement timings, and `Skew.violations` is the executable check. | `assumed_sound`: readings within the deployment's bound are within any area constant at least as large. `established_sound`: readings within an area's derived bound are within the deployment's when the derived bound is no larger. `identity_assumes`, `authority_establishes`: identity's 30 seconds and the storage authority's 4 seconds are on the sound side of 5. `Skew.standard_valid`, `Skew.standard_valid_placementScan`: the deployed bound is valid against the deployed lease, job, and settlement timings. `on_schedule_never_lapsed`, `fresh_claim_not_reclaimable`, `retry_delay_respected`, `settled_past_landing_for_all`: what each inequality of a valid bound buys on every agreeing clock. `Skew.violations_nil_iff`: the executable check reports nothing exactly when the bound is valid. |

### The fenced lease

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Lease` | Root of the fenced lease: the design (acquire, write, renew, release, crash), the statement that backs each guard, the acting rule for effects outside the database, the three weaker designs, and the module map. | None; the root imports the five modules below and lists their theorems. |
| `Hub.Lease.Protocol` | Lease timing (`Timing`, with the controller and placement scan constants), the lease row, events, the guard `Allowed`, the effect `apply`, and the decision procedure with its replay. | `Timing.controller_valid`, `Timing.placementScan_valid`: the deployed constants satisfy the timing inequalities. `holds_iff`, `unused_iff`: what the token comparison and the freshness guard mean. `check_sound`, `check_complete`: the decision accepts exactly the allowed steps. |
| `Hub.Lease.Invariant` | The lease invariant over the grant history, the safety theorems, the reachability exit, and numbered tokens (`Counted`: the next generation number used as the token). | `Inv.reach`: the invariant holds in every reachable state. `fenced_out`: after a takeover no token granted before it commits a write again. `one_writer_per_generation`: all writes committed under one generation came from one actor with one token. `stale_token_never_current`, `superseded_write_refused`: a token that is not current never becomes current, and its write is refused. `run_extends`: the generation never decreases and grants are never forgotten. `crash_keeps_durable`: a crash changes no durable field. `acquire_after_expiry`, `takeover_open_to_all`: any reading at or past the expiry may acquire with an unused token, and once the expiry is past by the skew bound on one clock, every agreeing replica may acquire. `counted_fresh`: the generation number is a fresh token with no assumption about randomness. |
| `Hub.Lease.Acting` | The rule for effects the database cannot fence: `mayAct` (stop `margin` seconds before the remembered expiry), `mayStart` (start an effect only if its whole budget fits), and `mustRenew`. | `mayAct_liveForAll`: a holder permitted to act sees the lease live for every clock within the bound. `mayStart_mayAct`: an effect that keeps to its budget lands while acting is still permitted. `on_schedule_may_act`, `not_due_may_act`: a holder that renews on schedule may act. `no_takeover_while_acting`, `no_takeover_while_effect_lands`: while the rule lets the holder act, no agreeing replica can acquire. |
| `Hub.Lease.Timed` | The lease beside one clock per actor (`Sys`), with time passing for all clocks at once and the skew bound kept by every step: the takeover window, the orphaned lease, the fair actors (time passing and one replica that keeps trying), and the timed replay. | `lapsed_by`, `lapsed_not_before`: the takeover window on readings. `standard_window`: 295 to 305 seconds for the controller lease. `step_within`, `run_within`: every step keeps the skew bound. `takeover_by`, `takeover_not_before`: the window in the timed system. `orphaned_refuses`: an orphaned lease refuses renew, write, and release. `Supply.numbers`: numbered tokens never run out. `Waiting.step`, `turn_enabled`, `turn_progress`, `step_stable`: the four obligations of the leads-to rule for an orphaned lease. `reacquired_eventually`: an orphaned lease is acquired again on every fair run. `trace_reaches`: the timed replay takes only steps of the timed system. |
| `Hub.Lease.Counterexample` | The lease with one rule dropped (`Rules`, `AllowedUnder`): admission only, no expiry, and a predictable token. | `allowedUnder_sound`: with every rule kept the weakened relation is the protocol. `admission_only_double_write`, `no_expiry_stuck`, `reused_token_double_write`: the three failures. |

### The epoch-fenced collector

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Epoch` | Root of the epoch-fenced collector: every invalidating mutation bumps one epoch row in its own step, a collector captures the epoch and applies only if it is unchanged, which mutations may skip the bump, the fairness rule for collectors, and the module map. | None; the root imports the three modules below and lists their theorems. |
| `Hub.Epoch.Protocol` | The pattern over an abstract resource (`System`), the proof obligation for mutations that skip the bump (`Harmless`, `Sound`), and capture, plan, apply, and mutate with the decision procedure and replay. | `ready_iff`: a collector may apply when it holds a plan captured at the current epoch. `check_sound`, `check_complete`: the decision accepts exactly the allowed steps. |
| `Hub.Epoch.Invariant` | The invariant under a sound choice of quiet mutations, the safety theorems, the four races for the epoch row, and the collector's exit. No theorem has a clock hypothesis. | `applied_plans_valid`: every plan ever applied was valid for the resource it was applied to. `one_apply_per_epoch`: at most one plan was applied from each epoch. `apply_planned`: what an apply does when the collector holds a plan. `apply_epoch_le`, `epoch_monotone`: the epoch never decreases. `apply_apply_one_winner`, `mutate_defeats_apply`, `apply_defeats_compared_mutation`, `compared_mutations_one_winner`: two parties racing from one epoch have exactly one winner. |
| `Hub.Epoch.Sweep` | A concrete instance: stored and referenced objects, deletion plans, and the writer's put, reference, and unreference. It shows both sides of the skip-the-bump rule. | `quiet_sound`: removing a reference may skip the bump. `ref_not_harmless`: adding one may not. `referenced_stored`: in every reachable store every referenced object exists. `quiet_ref_refused`: a reference that tries to skip the bump is refused. |

### The durable job

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Job` | Root of the durable job: the phase diagram, the design decisions (the claim counter as fence, bounded attempts and claims, request identity, dependencies, abandon, prune), what backs each guard, and the module map. | None; the root imports the six modules below and lists their theorems. |
| `Hub.Job.Protocol` | Job timing (`Timing`, with the webhook and placement scan constants), the backoff, phases, the row guards and row transitions, events, the guard `Allowed`, and the decision procedure with its replay. | `Timing.webhook_valid`, `Timing.placementScan_valid`: the deployed constants satisfy the inequalities. `backoff_le_cap`, `backoff_pos`, `backoff_monotone`: the retry delay is capped, positive, and non-decreasing. `webhook_backoff_schedule`, `webhook_backoff_capped`: 20, 40, 80, 160, 320 seconds as deployed, capped at an hour. `check_sound`, `check_complete`: the decision accepts exactly the allowed steps. |
| `Hub.Job.Invariant` | The table invariant (well-formed rows, lawful transitions, prerequisites present) and the safety, dependency, prune, and request-identity theorems. No theorem has a clock hypothesis. | `Inv.reach`: the invariant holds in every reachable state. `result_recorded_once`, `result_by_current_claim`: a result is recorded at most once, by the job's last claim. `attempts_bounded`: attempts and claims never exceed their caps. `ran_after_prerequisites`: a job that was ever claimed had every prerequisite succeeded. `reclaim_fences_old_owner`, `settled_refuses_owner`: a superseded or settled owner's steps are refused. `terminal_final`: a terminal row never changes; it can only be pruned. `stalled_not_released`, `stalled_step`: a job behind a dead prerequisite never runs. `prune_keeps_live`, `prune_respects_retention`: pruning removes only terminal rows past retention that no row needs. `claim_keeps_request`, `fail_new_request`: a reclaim re-issues the same request; a recorded failure starts another. |
| `Hub.Job.Liveness` | The steps that need no operator (`AutoStep`) and the reachability exits of every phase. | `crash_changes_nothing`: a worker crash changes no row. `can_abandon`: an operator can end any job that is not terminal. `claimed_can_exit`: a claimed job whose owner is gone is reclaimed and completed, or lapses. `blocked_can_succeed`, `stalled_can_cascade`: a blocked job whose prerequisites succeeded can succeed, and one behind a dead prerequisite can be recorded dead. `terminal_can_be_pruned`: a finished row can be removed. |
| `Hub.Job.Timed` | The job table beside one clock per worker: how one job's row is found and changed by each step, the measure of how far the job is from finishing, the fair actors (time passing, one worker that keeps claiming, claims that keep being resolved), the retry and reclaim windows, and the timed replay. Its namespace is `Hub.Job.Timed`. | `finishes_eventually`: a job that has left the blocked phase reaches a terminal phase on every fair run. `beat_keeps`: a heartbeat does not change the measure, so it is not progress. `claim_lowers`, `fail_lowers`, `complete_settles`, `lapse_settles`: the effect of each transition on the measure. `retry_claimable_by`, `retry_not_before`, `reclaim_by`, `reclaim_not_before`: the retry and reclaim windows, each plus or minus the skew bound. `next_attempt_by`: the next attempt can start within the claim lease plus the backoff plus the skew bound. `webhook_next_attempt`: 55 seconds after a first webhook failure, 3635 seconds at the cap. `trace_reaches`: the timed replay takes only steps of the timed system. |
| `Hub.Job.Scheduled` | The blocked phase under a fair scheduler, in the namespace `Hub.Job.Timed`: a blocked job stays blocked with the same prerequisites or has started, and the scheduler's release or cascade is enabled once every prerequisite has finished. | `waiting_step`, `done_step`: what a step can do to a blocked job and to its finished prerequisites. `schedulable`: a blocked job whose prerequisites have all finished can be released or cascaded. `gathered`: if each prerequisite eventually finishes, the job starts or they have all finished at one position. `blocked_starts_eventually`, `blocked_finishes_eventually`: with a fair scheduler the job starts, and with fair workers it finishes. |
| `Hub.Job.Counterexample` | Two weaker designs: a release that treats any terminal prerequisite as satisfied, and the `Ownerless` running row with no owner and no expiry. | `lax_release_runs_after_abandon`: the lax release runs work an operator stopped. `strict_release_refused`: the protocol refuses the same step. `Ownerless.ownerless_dilemma`: a live and an orphaned running row look alike, so the row is either stuck or run twice. |

## Exits

Each row says which kind of statement it is. **Exit.** is reachability: from
every state the hypotheses describe, some run of allowed steps reaches the
goal. **Fair.** is a statement about every run on which the named actions are
weakly fair. **Timed.** gives a bound in seconds on the clocks of the actors
involved.

| Theorem | Module | Statement |
| --- | --- | --- |
| `Ranking.eventually`, `Pursuit.eventually` | `Hub.Fair` | Fair. The rule itself: given the record of obligations, the goal is reached on every run on which each fair action is weakly fair. |
| `Ranking.canReach`, `Pursuit.canReach` | `Hub.Fair` | Exit. The same record gives reachability when every fair action is a step, so a fair-run theorem is never vacuous for want of a run. |
| `reacquirable` | `Hub.Lease.Invariant` | Exit. From any state, any actor with an unused token can come to hold the lease; no state locks it permanently. |
| `takeover_by`, `takeover_not_before` | `Hub.Lease.Timed` | Timed. After a renewal nobody followed, every actor may acquire by its own clock once the lifetime plus the skew bound has passed, and none may before the lifetime minus the skew bound. |
| `standard_window` | `Hub.Lease.Timed` | Timed. For the controller lease the window is 295 to 305 seconds after the last renewal. |
| `reacquired_eventually` | `Hub.Lease.Timed` | Fair. An orphaned lease is acquired again on every run in which time keeps passing and one replica keeps trying, whatever the other replicas do. |
| `reacquired_can_reach` | `Hub.Lease.Timed` | Exit. The same goal as reachability in the timed system, by waiting and trying. |
| `collector_can_apply` | `Hub.Epoch.Invariant` | Exit. From any state a collector can capture, plan, and apply. No fair-run form exists: a collector can lose every race to writers. |
| `can_abandon` | `Hub.Job.Liveness` | Exit. Any job that is not terminal is ended by one operator step. |
| `claimable_can_succeed`, `pending_can_succeed`, `retry_can_succeed` | `Hub.Job.Liveness` | Exit. A claimable, pending, or retrying job can succeed without an operator. |
| `claimed_can_exit` | `Hub.Job.Liveness` | Exit. A claimed job whose owner is gone can be reclaimed and completed while claims remain, and lapses to dead when none do. |
| `blocked_can_succeed`, `stalled_can_cascade` | `Hub.Job.Liveness` | Exit. A blocked job whose prerequisites have all succeeded can reach success; a job behind a dead prerequisite can be recorded dead by the scheduler. |
| `terminal_can_be_pruned` | `Hub.Job.Liveness` | Exit. A terminal row that no row references can be removed once its retention has passed. |
| `finishes_eventually` | `Hub.Job.Timed` | Fair. A job that has left the blocked phase reaches a terminal phase on every run in which time passes, one worker keeps claiming, and claims keep being resolved. |
| `finish_can_reach` | `Hub.Job.Timed` | Exit. The same goal as reachability in the timed system. |
| `retry_claimable_by`, `retry_not_before` | `Hub.Job.Timed` | Timed. A retry is claimable on every agreeing clock once one clock is past the due time by the skew bound, and on none earlier than the due time minus the bound. |
| `reclaim_by`, `reclaim_not_before` | `Hub.Job.Timed` | Timed. The same window around the expiry of a claim whose owner is silent. |
| `next_attempt_by` | `Hub.Job.Timed` | Timed. However an attempt ends, the next can start no later than the claim lease plus the backoff plus the skew bound after the claim. |
| `webhook_next_attempt` | `Hub.Job.Timed` | Timed. For webhook deliveries that is 55 seconds after a first failure and 3635 seconds at the backoff cap. |
| `blocked_starts_eventually` | `Hub.Job.Scheduled` | Fair. With a weakly fair scheduler, and prerequisites that each eventually finish, a blocked job leaves the blocked phase. |
| `blocked_finishes_eventually` | `Hub.Job.Scheduled` | Fair. With fair workers and time passing as well, it reaches a terminal phase. |

## Counterexamples

| Theorem | Module | Statement |
| --- | --- | --- |
| `advance_can_break_within` | `Hub.Clock` | One clock moves alone. Clocks that agreed within the bound stop agreeing, so the bound cannot be derived and stays an assumption. |
| `tighter_assumption_unsound` | `Hub.Clock.Deployment` | An area assumes 4 seconds under a 5 second deployment bound. Readings 5 seconds apart satisfy the deployment's bound and not the area's hypothesis. |
| `admission_only_double_write` | `Hub.Lease.Counterexample` | The token comparison is dropped from the write, which trusts the holder's clock instead. A superseded holder's write commits after the takeover. |
| `no_expiry_stuck` | `Hub.Lease.Counterexample` | Expiry is dropped: only the holder can free the lock. The holder crashes and no run acquires the lease again. |
| `reused_token_double_write` | `Hub.Lease.Counterexample` | Token freshness is dropped. Two replicas derive the same token, and the comparison passes for both. |
| `quiet_ref_deletes_referenced` | `Hub.Epoch.Sweep` | Adding a reference skips the epoch bump. A plan captured before the reference is applied after it and deletes a referenced object. |
| `lax_release_runs_after_abandon` | `Hub.Job.Counterexample` | Any terminal prerequisite releases a dependent. A job whose prerequisite an operator abandoned is released and runs. |
| `Ownerless.without_reissue_stuck`, `Ownerless.with_reissue_double`, `Ownerless.ownerless_dilemma` | `Hub.Job.Counterexample` | A running row records no owner and no expiry. Without re-issue an orphaned row is stuck; with re-issue on a timer a live row is run twice; no rule avoids both. |
