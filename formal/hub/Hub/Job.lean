import Hub.Job.Protocol
import Hub.Job.Invariant
import Hub.Job.Liveness
import Hub.Job.Counterexample
import Hub.Job.Timed
import Hub.Job.Scheduled

/-!
# The durable job

Every piece of Hub background work is a row that some replica picks up, works
on, and settles: a deletion job, a topology operation, a pin-resolution job,
a webhook delivery, a placement scan, a queue execution. Every replica runs
every loop, a replica can stop at any instant, and no replica knows the time
on another. This module specifies one job row that is correct under those
conditions, and proves it, so that each kind of work instantiates it with its
own payload, result, and constants.

## The row

A job has an identity, a payload, a list of prerequisite jobs, a phase, and
two counters.

```text
            submit
              |
   +----------+-----------+
   v (has prerequisites)  v (none)
 blocked --release-->  pending --claim--> claimed --complete--> succeeded
   |                                       ^  |  \
   | cascade                    claim      |  |   +--lapse (no claims left)--+
   v  (a prerequisite is dead)  (due, or   |  | fail                         v
  dead                           expired)  |  +--> retry (attempts left)    dead
                                           +---------+     or dead (none)
 any phase that is not terminal --abandon--> dead (abandoned)
 succeeded | dead --prune (after retention, unreferenced)--> removed
```

* `attempt` counts attempts recorded as failed. It names the current attempt.
* `claims` counts claims ever made. It names the current claim, and it is the
  **fence**: `heartbeat`, `complete`, and `fail` carry the claim number their
  caller was given and take effect only if it is still the row's `claims`.

## Design decisions

**The fence is a counter on the row, not a secret.** A claim increments
`claims` in the statement that takes the job, so two claimers racing for one
row get different numbers or one of them gets nothing, with no assumption
about a token generator. A worker that was taken over, for any reason,
presents a number that is no longer current and is refused
(`reclaim_fences_old_owner`).

**Clocks decide only when a claim may be taken, never whether a write is
valid.** A claim expires by the *claimer's* clock. A replica with a fast
clock may therefore reclaim a job whose owner is alive; the owner's next step
is refused and the work is repeated, not doubled. No safety theorem in this
module has a clock hypothesis. A long-running owner follows the acting rule
of `Hub.Lease.Acting` before any effect the row cannot fence.

**A crash is not an event the database sees.** There is no release step.
A claimed row always carries an expiry, so the work is always recoverable:
reclaimed while claims remain, recorded dead when they do not
(`claimed_can_exit`). A `running` state with no owner and no expiry has no
correct recovery rule at all (`Ownerless.ownerless_dilemma`).

**Attempts and claims are both bounded.** `maxAttempts` bounds recorded
failures; a failing job waits `backoff` between attempts and then is dead.
`maxClaims` bounds claims in total, so a job that kills every worker that
touches it, and so never records a failure, is also eventually dead instead
of being reclaimed forever.

**Each attempt has one request identity.** `Job.request` is the pair of the
job's identity and its attempt number. A reclaim keeps it
(`claim_keeps_request`): when an owner vanishes after sending its effect, the
next owner sends *the same request*, and a receiver that remembers request
identities answers it without acting twice. A recorded failure changes it
(`fail_new_request`). An owner must therefore record `fail` only for an
attempt that it knows had no effect or whose effect is safe to repeat under a
new identity; when the outcome is unknown, it lets the claim expire, and the
reclaim re-issues the same request.

**Only success satisfies a dependency.** A blocked job is released when every
prerequisite *succeeded*. A prerequisite that is dead for any reason,
including an operator's abandon, never releases a dependent
(`stalled_not_released`). The dependent is instead recorded dead by `cascade`
(`stalled_can_cascade`) or abandoned itself; it never runs
(`stalled_step`). Treating "terminal" as "satisfied" runs work that an
operator stopped (`lax_release_runs_after_abandon`).

**An operator's abandon is recorded as what it is.** The row becomes `dead`
with the reason `abandoned`, never `succeeded`, and a completion that arrives
afterwards is refused (`settled_refuses_owner`).

**Finished rows are pruned, carefully.** A terminal row is deleted after its
retention, and only while no row lists it as a prerequisite, so a dependent
never loses sight of the prerequisite that releases or dooms it
(`Inv.prune`, `prune_keeps_live`). Retention must exceed the longest time a
submitter might retry a submit with the same identity, or the retried submit
creates the job again.

## What backs each guard

Every guard but two is a condition on the row being written, in the `WHERE`
clause of the single `UPDATE` that makes the transition, with the affected
row count checked: `claims = :mine AND phase = 'claimed'` for the owner
steps; phase, due time, expiry, and `claims < :cap` for `claim`.

The two that read other rows:

* `release` and `cascade` read prerequisite phases. This is sound without a
  lock because the fact read is stable: a terminal phase never changes
  (`terminal_final`) and a referenced row is never pruned.
* `submit` and `prune` rely on a foreign key from each prerequisite edge to
  the prerequisite's row: the insert fails if the prerequisite is missing,
  and the delete fails while an edge refers to the row.

## Modules

* `Hub.Job.Protocol`: timing, backoff, rows, steps, and the decision
  procedure.
* `Hub.Job.Invariant`: the invariant and the safety theorems.
* `Hub.Job.Liveness`: every job has an exit.
* `Hub.Job.Counterexample`: the two weaker designs and their failures.
* `Hub.Job.Timed`: the table beside the workers' clocks: a started job
  finishes on every fair run, and when its next attempt can start.
* `Hub.Job.Scheduled`: a blocked job starts, and so finishes, under a fair
  scheduler once its prerequisites finish.

## Theorems

* `Timing.webhook_valid`, `Timing.placementScan_valid`: the deployed
  constants satisfy the inequalities.
* `backoff_le_cap`, `backoff_pos`, `backoff_monotone`,
  `webhook_backoff_schedule`, `webhook_backoff_capped`: the retry delay is
  capped, positive, non-decreasing, and 20 to 320 seconds as deployed.
* `check_sound`, `check_complete`, `replay_reaches`, `trace_reaches`: the
  decision accepts exactly the allowed steps, and a replay takes only steps
  of the protocol.
* `Inv.step`, `Inv.reach`: the invariant holds in every reachable state.
* `result_recorded_once`, `result_by_current_claim`: a result is recorded at
  most once, by the job's last claim.
* `attempts_bounded`: attempts and claims never exceed their caps.
* `ran_after_prerequisites`: a job that was ever claimed had every
  prerequisite succeeded.
* `claims_grow`, `reclaim_fences_old_owner`, `settled_refuses_owner`: a
  superseded or settled owner's steps are refused.
* `terminal_final`: a terminal row never changes; it can only be pruned.
* `stalled_not_released`, `stalled_step`: a job behind a dead prerequisite
  never runs.
* `prune_keeps_live`, `prune_respects_retention`: pruning removes only
  terminal rows past their retention.
* `claim_keeps_request`, `heartbeat_keeps_request`, `fail_new_request`: a
  re-issued attempt is the same request; a new attempt is a new one.
* `can_abandon`, `claimable_can_succeed`, `pending_can_succeed`,
  `retry_can_succeed`, `claimed_can_exit`, `blocked_can_succeed`,
  `stalled_can_cascade`, `terminal_can_be_pruned`: every job has an exit.
* `lax_release_runs_after_abandon`, `strict_release_refused`: why only
  success satisfies a dependency.
* `Ownerless.ownerless_dilemma` and its parts: why a claimed row needs an
  owner and an expiry.
* `Timed.finishes_eventually`, `Timed.blocked_finishes_eventually`: on every
  run in which time passes, a worker keeps claiming, claims keep being
  resolved, and the scheduler keeps looking, a job reaches a terminal phase.
* `Timed.next_attempt_by`, `Timed.retry_not_before`,
  `Timed.reclaim_not_before`: the next attempt can start no later than
  `lease + backoff + skew` after a claim, and a retry or reclaim no earlier
  than its delay or lease minus the skew bound.
-/
