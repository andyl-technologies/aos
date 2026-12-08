import Hub.Lease.Protocol
import Hub.Lease.Invariant
import Hub.Lease.Acting
import Hub.Lease.Counterexample
import Hub.Lease.Timed

/-!
# The fenced lease

Every Hub replica runs every background loop and there is no leader. When one
replica at a time should drive a piece of work (reconcile one controller
target, scan one placement, build one inventory generation), the replicas
share a **lease**: a database row naming the current holder, with an expiry.
This module specifies the one correct shape of that row and proves it, so
that each controller instantiates it instead of designing its own.

## The design

The lease row holds an optional holder (a **token** and an **expiry**) and a
**generation** that increases by one on every acquisition. It protects a
**resource**: the rows the holder is allowed to write.

* **Acquire.** A replica may take the lease when it is free, or when it has
  expired *by the acquirer's own clock*. It presents a token that has never
  been granted on this lease. The generation goes up by one.
* **Write.** Every write to the protected resource carries the writer's token
  and commits only if that token is the current holder's token, *compared in
  the same atomic step as the write*. This is the whole of the safety
  argument: a holder that was taken over is refused at the database, whatever
  it believes and whatever its clock says.
* **Renew.** The holder extends its expiry; the token comparison is the same.
* **Release.** The holder gives the lease up early; the comparison is the same.
* **Crash.** A process that dies, or is stopped, loses the token it held in
  memory and changes nothing durable. The Hub's graceful shutdown gives loops
  ten seconds and then drops them at an arbitrary point with no release step,
  so a shutdown is a crash. The lease then simply runs out.

Clock readings are inputs to events, not part of the state. Every theorem
about the fenced design therefore holds for arbitrary readings: fast, slow,
jumping, or stepping backwards. A fast clock can take the lease early; it
cannot make two holders write.

## What backs each guard

One transaction, one checked statement on the lease row:

* *Acquire*: `UPDATE lease SET token, generation = generation + 1, expires
  WHERE generation = :read AND (token IS NULL OR expires <= :now)` expecting
  one row. Two acquirers racing from one generation compare-and-swap the same
  row; one wins. Token freshness is either a property of the token source (a
  random 122-bit identifier) or free: use the new generation number as the
  token (`counted_fresh`).
* *Write, renew, release*: `UPDATE lease SET ... WHERE token = :mine`
  expecting one row, placed in the same checked batch as the protected write.
  The lease row is written by the batch, so the comparison is a
  compare-and-swap on a row the transaction locks; no snapshot of another
  table is trusted.

## Long work and effects outside the database

A token comparison fences database writes. It cannot fence an effect that
lands elsewhere: an object-store copy, a provider call, an outbound request.
For those the holder must stop early, by its own clock, and that is the one
place this module needs the skew bound of `Hub.Clock`:

* `mayAct`: act only while the remembered expiry is more than `margin`
  seconds away. `Timing.Valid` requires `skew ≤ margin`.
* `mayStart`: start an effect only if its whole time budget fits before that
  point, and bound the effect by a deadline on the same clock.
* `mustRenew`: renew every `heartbeat` seconds; `Timing.Valid` leaves room
  for one missed heartbeat before `mayAct` turns false.

`no_takeover_while_acting` and `no_takeover_while_effect_lands` connect the
rule to the protocol: while the rule lets the holder act, no replica whose
clock agrees with the holder's within the bound can take the lease.

## Why not something simpler

Three weaker designs appear in practice; each is defined here as the same
protocol with one rule dropped (`Rules`), with a run that reaches the failure.

* **Admission only** (`admission_only_double_write`): the lease is checked
  when work starts and the write trusts the holder's own clock. One stale
  reading (skew, or a stall longer than the remaining lease) and a superseded
  holder's write commits after the takeover.
* **No expiry** (`no_expiry_stuck`): a lock row that only its holder can
  delete. The holder crashes and the lock is held forever.
* **Predictable token** (`reused_token_double_write`): a token derived from a
  static worker name and a time bucket is the same for two replicas, so the
  comparison passes for both.

## Modules

* `Hub.Lease.Protocol`: timing, state, steps, and the decision procedure.
* `Hub.Lease.Invariant`: the invariant, the safety theorems, and the exits.
* `Hub.Lease.Acting`: the rule for effects the database cannot fence.
* `Hub.Lease.Counterexample`: the three weaker designs and their failures.
* `Hub.Lease.Timed`: the lease beside the actors' clocks: when a crashed
  holder's lease can be taken over, and that it is taken over on every run in
  which time passes and a replica keeps trying.

## Theorems

* `Timing.controller_valid`, `Timing.placementScan_valid`: the deployed
  constants satisfy the inequalities.
* `holds_iff`, `unused_iff`: what the two guards mean.
* `check_sound`, `check_complete`: the decision accepts exactly the allowed
  steps.
* `replay_reaches`, `trace_reaches`: a replay takes only steps of the protocol.
* `Inv.step`, `Inv.reach`: the invariant holds in every reachable state.
* `acquire_bumps`: an acquisition raises the generation by exactly one.
* `run_extends`: over any run the generation never decreases, grants are
  never forgotten, and every newly committed write carries a generation at
  least the one the run started from.
* `one_writer_per_generation`: all writes committed under one generation were
  made by one actor with one token.
* `fenced_out`: after a takeover, no token granted before it ever commits a
  write again.
* `stale_token_never_current`: a token that is not current never becomes
  current again.
* `superseded_write_refused`: a write by a holder that was taken over is
  refused and changes nothing.
* `crash_keeps_durable`: a crash changes no durable field.
* `reacquirable`: from any state, any actor with an unused token can reach
  holding the lease; no state locks the lease permanently.
* `acquire_after_expiry`, `takeover_open_to_all`: any reading at or past the
  expiry may take the lease; once it is past by the skew bound, every replica
  whose clock agrees may.
* `counted_step`, `counted_fresh`: using the next generation number as the
  token satisfies the freshness guard with no assumption about randomness.
* `mayAct_liveForAll`, `mayStart_mayAct`, `on_schedule_may_act`: the acting
  rule implies `Hub.Clock.liveForAll`; a started effect lands while acting is
  still permitted; a holder that renews on schedule may always act.
* `not_due_may_act`: a holder not yet due to renew may act.
* `no_takeover_while_acting`, `no_takeover_while_effect_lands`: while the
  rule lets the holder act, no agreeing replica can acquire.
* `allowedUnder_sound`: the weakened relation with every rule kept is the
  protocol.
* `admission_only_double_write`, `no_expiry_stuck`,
  `reused_token_double_write`: the three counterexamples.
* `Timed.takeover_by`, `Timed.takeover_not_before`: a crashed holder's lease
  can be taken by every replica `ttl + skew` seconds after its last renewal,
  and by none earlier than `ttl - skew`.
* `Timed.reacquired_eventually`: an orphaned lease is acquired again on every
  run in which time passes and one replica keeps trying.
-/
