import Hub.Cache.Replicate
import Hub.Cache.Counterexample

/-!
# Replication: what each rule prevents

`Hub.Cache.Replicate.Rules` switches two rules of the replication layer
off. For each, this module gives a concrete run that the weakened layer
accepts and that ends in a state the specification never reaches, and shows
what the specification does with the same run. The runs use the two
placements, the world, and the timing of `Hub.Cache.Counterexample`.

## A copied narinfo admitted without its closure

With `closureFirst` off, a copy of a narinfo is admitted to a placement on
the ticket checks alone. The replica then stores a narinfo whose archive it
does not hold, and a reader of the replica is told of an archive it cannot
fetch. The specification refuses the copy at its first step, with the
pipeline's own reason: the archive is not on the destination.

## A mark that outlives its object

With `dropMarks` off, a completeness mark survives the collection of its
store path. After the collector tombstones the path and a worker deletes its
narinfo, the placement is still marked complete for a store path it no
longer holds. Under the specification the same run is accepted and ends
with no mark: the transaction that tombstones the path removes it.

## A source that changes during a copy

There is no such run, and so no rule to weaken. While a copy's destination
ticket is active no other ticket is active on the key, on any placement,
and no deletion of the key begins or lands
(`Hub.Cache.Replicate.source_unchanged`).

## Theorems

* `witnesses_reaches`: a replay that ends in a bad state is a run of the
  weakened protocol.
* `bare_copy_serves_narinfo_without_nar`, `bare_copy_refused`: the closure
  rule.
* `kept_mark_outlives_narinfo`, `strict_drops_mark`: the mark rule.
-/

namespace Hub.Cache.Replicate.Counterexample

open Hub.Cache.Counterexample (primary replica world timing published acknowledged planned
  narinfoJob narinfoLoc)

attribute [local instance] Hub.Cache.Counterexample.twoPlacements

/-- Whether replaying steps from an empty cache accepts every one and ends in
a state satisfying a test. -/
def witnesses (rules : Rules) (events : List Event) (bad : State → Bool) : Bool :=
  match replay rules world timing State.initial events with
  | .ok t => bad t
  | .error _ => false

/-- Whether replaying steps from an empty cache is first refused at an
index. -/
def refusedAt (rules : Rules) (events : List Event) (index : Nat) : Bool :=
  match replay rules world timing State.initial events with
  | .ok _ => false
  | .error (i, _) => i == index

/-- A replay that ends in a bad state is a run of the weakened protocol that
reaches one. -/
theorem witnesses_reaches {rules : Rules} {events : List Event} {bad : State → Bool}
    (h : witnesses rules events bad = true) :
    ∃ t, Star (StepUnder rules world timing) State.initial t ∧ bad t = true := by
  unfold witnesses at h
  split at h
  · next t done => exact ⟨t, replay_reaches done, h⟩
  · cases h

/-! ## A copied narinfo admitted without its closure -/

/-- Store path 3 is published on the primary placement, and its narinfo
alone is copied to the replica. -/
def bareCopyRun : List Event :=
  published.map .cache ++
    [.copyBegin 3 (.narinfo 3) primary replica 60, .transfer 3, .cache (.ticketComplete 3 61)]

/-- **Without the closure rule a copy leaves a narinfo without its
archive.** The replica stores the narinfo of store path 3 and not its
archive. -/
theorem bare_copy_serves_narinfo_without_nar :
    ∃ t, Star (StepUnder ⟨true, false⟩ world timing) State.initial t ∧
      ((t.cache.store ⟨replica, .narinfo 3⟩).isSome &&
        (t.cache.store ⟨replica, .nar 3⟩).isNone) = true :=
  witnesses_reaches (events := bareCopyRun) (by decide)

/-- The specification refuses the copy of the narinfo at its first step. -/
theorem bare_copy_refused : refusedAt .strict bareCopyRun 10 = true := by decide

/-! ## A mark that outlives its object -/

/-- The plan is applied and a worker's delete request for the narinfo
lands. -/
def collected : List Hub.Cache.Event :=
  [.gcApply 2 122, .job (.claim narinfoJob 1 131), .land narinfoJob 0]

/-- The primary placement is marked complete for store path 3; the path is
then collected and a worker deletes its narinfo. -/
def keptMarkRun : List Event :=
  published.map .cache ++ [.placementComplete primary 3] ++
    (acknowledged ++ planned ++ collected).map .cache

/-- **Without the mark rule a placement stays marked complete for a store
path it no longer holds.** The mark is there, the store path is not an
active object, and its narinfo is gone from the placement. -/
theorem kept_mark_outlives_narinfo :
    ∃ t, Star (StepUnder ⟨false, true⟩ world timing) State.initial t ∧
      (decide ((primary, 3) ∈ t.complete) && !isActive t.cache.objects 3 &&
        (t.cache.store narinfoLoc).isNone) = true :=
  witnesses_reaches (events := keptMarkRun) (by decide)

/-- Under the specification the same run is accepted and leaves no mark. -/
theorem strict_drops_mark :
    ∃ t, Star (Step world timing) State.initial t ∧ t.complete.isEmpty = true :=
  witnesses_reaches (rules := .strict) (events := keptMarkRun) (by decide)

end Hub.Cache.Replicate.Counterexample
