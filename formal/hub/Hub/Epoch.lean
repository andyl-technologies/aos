import Hub.Epoch.Protocol
import Hub.Epoch.Invariant
import Hub.Epoch.Sweep

/-!
# The epoch-fenced collector

A collector deletes what nothing needs: unreferenced cache objects,
unreferenced blobs, superseded generations. It decides from a snapshot, and
the decision is only right for the state it was computed from. Meanwhile
writers keep running on every replica, and there is no lock a collector could
take that all of them would honor without stopping the service. This module
specifies the pattern the Hub uses instead, and proves it.

## The design

The resource being collected has one **epoch**: a counter on a single row
that belongs to the resource (one per binary cache, one per registry).

* **Every mutation that could invalidate a collection bumps the epoch, in the
  same atomic step as its change.** Not before, not after, not in a second
  transaction.
* **A collector captures the epoch first**, then reads whatever it needs and
  computes a plan.
* **A collector applies its plan only if the epoch still equals the value it
  captured**, and bumps the epoch itself, in the same atomic step as the
  plan's changes.

So an apply that commits knows that no invalidating mutation committed after
its capture: the plan was computed from the state it is applied to. An apply
that loses the comparison has done nothing; the collector captures again.

The pattern is a compare-and-swap on one row. It needs no lease, no lock, and
no clock, and it is safe under every interleaving and on every database the
Hub supports, because both parties write the same row.

### Which mutations may skip the bump

Only a mutation that cannot make any valid plan invalid. That is a property
to prove about each mutation class (`System.Harmless`, collected as `Sound`),
never a judgment that a mutation "is not really a write". The instance in
`Hub.Epoch.Sweep` shows both sides: removing a reference is harmless;
*starting* to depend on an object is not, and the design that lets it skip
the bump deletes a referenced object
(`Sweep.quiet_ref_deletes_referenced`). The Hub instance of that
counterexample is the cache write ticket, whose begin step must bump the
cache epoch.

### Mutations that depend on what a collection changes

A mutation that only bumps always commits, and commits against whatever the
collector left. If the mutation's own precondition was evaluated earlier,
from reads a collection could have changed, the writer passes the epoch it
read and the mutation compares it (`Event.mutate` with `expect`). Then the
writer and the collector race for one row and exactly one wins
(`apply_defeats_compared_mutation`, `mutate_defeats_apply`). The alternative,
used by `Sweep`, is for the mutation to re-check its precondition on a row it
locks in its own transaction.

### Captured plans that wait for review

A plan may be stored durably and applied later (the Hub's reviewed GC plans).
Nothing changes: the stored plan carries its captured epoch, and the apply
compares it. A plan that outlived a mutation is refused with `staleEpoch` and
must be recomputed; it is never "revalidated" piecemeal.

## Fairness: collectors must not starve

Safety costs the collector liveness in one way: a writer stream that commits
between every capture and apply defeats every attempt. `collector_can_apply`
shows this is only ever a scheduling matter, since from every state the run
"capture, plan, apply" with no writer in between is legal. To make it happen
in practice the specification requires:

1. **Short windows.** A collector captures immediately before it plans, and
   plans in bounded pieces (one page, one prefix), so that the time between
   capture and apply is short compared with the gap between mutations.
2. **Retry with backoff**, and count consecutive losses.
3. **A collection gate after repeated losses.** After a fixed number of
   losses the collector takes a gate on the resource: a `Hub.Lease`, with a
   token and an expiry, that bumping mutations check in their own transaction
   and wait behind. The gate only pauses writers; the epoch comparison still
   decides safety, so a gate that has expired by a writer's fast clock costs
   the collector one more retry and nothing else. The gate must be a lease
   with an expiry. A gate row with no expiry, removed only by the collector
   that created it, is held forever when that collector crashes mid-apply
   (`Hub.Lease.no_expiry_stuck`), and every writer to the resource is then
   refused forever.

## What backs each guard

* Bump: `UPDATE state SET epoch = epoch + 1 WHERE id = :resource`, expecting
  one row, in the mutation's transaction.
* Compared bump and apply: the same statement with `AND epoch = :read`.
* Nothing else. In particular the collector does not prove "no writer is
  active" by looking for rows in another table: under statement-snapshot
  isolation such a check can miss a concurrent insert. A writer that must
  exclude collection for longer than one transaction (an upload in progress)
  records that as a reference, with a bump, and removes it with another.

## Modules

* `Hub.Epoch.Protocol`: the resource, state, steps, and the decision
  procedure.
* `Hub.Epoch.Invariant`: the invariant, safety, races, and the retry theorem.
* `Hub.Epoch.Sweep`: an instance, its end-to-end safety theorem, and the
  counterexample.

## Theorems

* `ready_iff`: a collector may apply when it holds a plan captured at the
  current epoch.
* `check_sound`, `check_complete`: the decision accepts exactly the allowed
  steps.
* `replay_reaches`, `trace_reaches`: a replay takes only steps of the
  protocol.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `apply_plan_valid`: a plan that may be applied is valid for the resource it
  is about to be applied to.
* `applied_plans_valid`: every plan ever applied was valid when applied.
* `one_apply_per_epoch`: at most one plan was ever applied from each epoch.
* `epoch_monotone`: the epoch never decreases.
* `apply_apply_one_winner`: two collectors ready at one epoch have exactly
  one winner.
* `mutate_defeats_apply`, `apply_defeats_compared_mutation`: a mutation and
  an apply racing from one epoch have exactly one winner.
* `compared_mutations_one_winner`: two mutations comparing one epoch have one
  winner.
* `collector_can_apply`: from any state a collector can capture, plan, and
  apply.
* `Sweep.quiet_sound`, `Sweep.ref_not_harmless`: which mutations of the
  instance may skip the bump.
* `Sweep.referenced_stored`: the instance never holds a reference to a
  deleted object.
* `Sweep.quiet_ref_refused`: a reference that tries to skip the bump is
  refused.
* `Sweep.quiet_ref_deletes_referenced`: the counterexample for a mutation
  class that skips the bump.
-/
