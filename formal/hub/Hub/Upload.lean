import Hub.Upload.Cleanup
import Hub.Upload.Complete
import Hub.Upload.Counterexample
import Hub.Upload.Denial
import Hub.Upload.Fairness
import Hub.Upload.Invariant
import Hub.Upload.Journal
import Hub.Upload.Keys
import Hub.Upload.Lifecycle
import Hub.Upload.LifecycleInvariant
import Hub.Upload.LifecycleLiveness
import Hub.Upload.Liveness
import Hub.Upload.Local
import Hub.Upload.Native
import Hub.Upload.Reaper
import Hub.Upload.Reservation
import Hub.Upload.Restore
import Hub.Upload.RestoreGuard
import Hub.Upload.RestoreReconcile
import Hub.Upload.Runtimes
import Hub.Upload.Safety
import Hub.Upload.Session
import Hub.Upload.Staging
import Hub.Upload.Token
import Hub.Upload.TokenInvariant
import Hub.Upload.TokenLiveness
import Hub.Upload.TokenRefusal
import Hub.Upload.Whole
import Hub.Upload.WholeBook
import Hub.Upload.WholeDesk
import Hub.Upload.WholeInvariant
import Hub.Upload.WholeLiveness
import Hub.Upload.WholeNative
import Hub.Upload.WholeRefine
import Hub.Upload.WholeRestore
import Hub.Upload.WholeSafety
import Hub.Upload.WholeTokens

/-!
# Direct uploads

A direct upload lets a client send bytes straight to object storage. The
client uploads parts to a staging upload under short-lived capabilities; the
service closes and verifies the staged bytes, promotes them to the final key
through that key's guard (`Hub.Effect`), and commits the session row. This
area specifies that protocol and proves that a committed session's final key
holds exactly the admitted bytes, that commit and abort exclude each other,
that every session ends with nothing left behind, and that no client
capability can write a final key.

## The protocol around one final key

* `Hub.Upload.Session`: the timing constants, the session row and its
  transitions, and today's row machine.
* `Hub.Upload.Reservation`: facts about the final key's guard that the
  protocol needs.
* `Hub.Upload.Complete`: the whole protocol around one final key, with any
  number of sessions: rows, journals, staging objects, the guard, and the
  reservation.
* `Hub.Upload.Local`, `Hub.Upload.Invariant`: the invariant, per session and
  for the whole state.
* `Hub.Upload.Safety`, `Hub.Upload.Liveness`: the headline theorems and the
  exits from every reachable state.
* `Hub.Upload.Denial`: the two refusal reasons no run reaches.

## The promotion permission

* `Hub.Upload.Token`: the permission as a signed token, checked by the guard
  without reading the row.
* `Hub.Upload.TokenInvariant`, `Hub.Upload.TokenLiveness`: every run is a
  run of `Hub.Upload.Complete`, so the headlines hold with separate actors;
  forged, replayed, expired, and mismatched tokens are refused; the exits
  are kept.
* `Hub.Upload.TokenRefusal`: the guard's own rule never refuses a token that
  passes the token conditions.
* `Hub.Upload.Keys`: one copy of the protocol at every final key, and the
  headlines stated once for the whole.

## The parts of the protocol

* `Hub.Upload.Journal`: the upload journal's turn clock, effect ledger,
  parts, and markers.
* `Hub.Upload.Staging`: the client's capabilities and the provider's staging
  object.
* `Hub.Upload.Lifecycle`, `Hub.Upload.LifecycleInvariant`,
  `Hub.Upload.LifecycleLiveness`: one session's staging upload from its
  creation, through part grants and reports, to its removal or its record as
  a leak and the sweep that reclaims it.
* `Hub.Upload.Cleanup`: the journal's cleanup alarm.
* `Hub.Upload.Reaper`, `Hub.Upload.Fairness`: the reaper's two phases and
  its cursor while sessions keep arriving.

## Restores and runtimes

* `Hub.Upload.Restore`, `Hub.Upload.RestoreReconcile`: one session and its
  book at the guard under database restores, and the reconciler.
* `Hub.Upload.RestoreGuard`: that book read from the state `Hub.Effect`
  really has, and the guard's steps, its restore included, as moves of the
  book.
* `Hub.Upload.Native`, `Hub.Upload.Runtimes`: the hybrid and the standalone
  native runtime as one protocol.

## The whole protocol

* `Hub.Upload.Whole`: one protocol for everything above: any number of
  sessions on any final keys, each key's guard as `Hub.Effect` has it, each
  session's staging upload and journal, tokens, the slot pool, backups, and
  database restores.
* `Hub.Upload.WholeBook`, `Hub.Upload.WholeDesk`, `Hub.Upload.WholeTokens`:
  each session's book read from the guard, what every guard keeps true, and
  who may write a key.
* `Hub.Upload.WholeInvariant`: the invariant, which every step keeps, a
  restore included.
* `Hub.Upload.WholeSafety`, `Hub.Upload.WholeLiveness`: the headlines over
  the whole protocol, the counterexamples to its two weaker rules, and the
  run by which every session ends from every reachable state.
* `Hub.Upload.WholeRefine`, `Hub.Upload.WholeRestore`: how the smaller
  models relate to the whole: which it refines, and why the others are not
  projections.
* `Hub.Upload.WholeNative`: the standalone native runtime of the whole
  protocol.

## What today's code does

* `Hub.Upload.Counterexample`: a finite model of the current shape and the
  runs that break it.
-/
