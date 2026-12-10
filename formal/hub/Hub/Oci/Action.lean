import Hub.Job
import Hub.Store
import Hub.Oci.Catalog

/-!
# Placement actions, provider deletes, and pulls

`Hub.Oci.Gc` treats three things abstractly: a placement action moves
`waiting → sent → confirmed | dead`; the provider deletes an object only at
the upload version the request names; a pull returns catalogued bytes. This
module ties each to the shared substrate that specifies it.

## A placement action is a job

Each physical delete of a garbage-collection run is one row of
`oci_gc_placement_actions`, and that row is a `Hub.Job` job: claimed under a
lease with a claim number, retried with capped backoff, and dead after a
bounded number of attempts or claims. `Timing.action` gives the constants.
`phaseOf` maps the job's phase to the action phase the run sees:

```text
 blocked | pending | retry  ->  waiting
 claimed                    ->  sent
 succeeded                  ->  confirmed
 dead                       ->  dead
```

A blocked job is an action whose manifest parent is not yet deleted: the
dependency is the top-down dispatch order of `Hub.Oci.Gc`.

`action_exits` is `Hub.Job.claimed_can_exit` read through `phaseOf`: an
action that was sent always reaches `confirmed` or `dead`, whatever became
of the worker that held it. This is the fact `Hub.Oci.applying_can_complete`
builds on. `action_result_once` and `stale_worker_refused` are the job
theorems that make a retried or reclaimed delete safe to record.

## How an object is deleted depends on the provider

`Hub.Store.DeleteClass` says what a provider does with a conditional
delete. `deleteMode` picks the request:

* `conditional`: send `deleteIfMatch` with the upload version recorded in
  the delete intent. `conditional_delete_exact` says the provider removes
  the object only when it is still that upload, which is the `providerDelete`
  step of `Hub.Oci.Gc`; a replacement pushed since survives.
* `unsupported`: the provider refuses the conditional form. Hub then deletes
  only under its own per-key serialization of writers and the delete
  (`Hub.Store.split_delete_serialized`), with a `head` first.
* `ignored`: the provider accepts the condition and ignores it.
  `ignored_condition_deletes_replacement` shows the delete removing an
  object of a different upload. Such a placement cannot be collected
  safely, so `deleteMode` refuses and the action dies with a recorded leak.

## A pull serves only catalogued bytes

`pull` reads an object for a digest: the catalog row must be active, the
request is `getIfMatch` on the catalogued entity tag, and the answer is
served only if its digest is the digest asked for. `pull_exact` says so, and
`pull_refuses_uncatalogued` that a tombstoned or absent row serves nothing
even when the object is still stored.

## Theorems

* `Timing.action_valid`: the action constants satisfy the job inequalities.
* `phaseOf_terminal`: a job is terminal exactly when its action is.
* `phaseOf_confirmed`: an action is confirmed exactly when its job
  succeeded.
* `action_exits`: a sent action can always reach a terminal phase.
* `action_result_once`: a confirmation is recorded at most once.
* `stale_worker_refused`: a worker whose claim was taken over cannot record.
* `conditional_delete_exact`: a conditional delete removes the object only
  at the version named.
* `conditional_delete_spares_other_keys`: it never touches another key.
* `ignored_condition_deletes_replacement`: why the `ignored` class is
  refused.
* `deleteMode_refuses_ignored`: the mode chosen for each class.
* `pull_exact`, `pull_refuses_uncatalogued`: what a pull serves.
-/

namespace Hub.Oci.Actions

/-! ## Actions as jobs -/

/-- Placement actions: a one hour claim, retries from 30 seconds doubling to
an hour, 8 attempts, at most 24 claims, kept 30 days. -/
def Timing.action : Hub.Job.Timing :=
  { lease := 3600, backoffBase := 30, backoffCap := 3600, maxAttempts := 8, maxClaims := 24,
    retention := 30 * 86400 }

/-- The action constants satisfy the job inequalities. -/
theorem Timing.action_valid : Timing.action.Valid :=
  ⟨by decide, by decide, by decide, by decide, by decide⟩

/-- What an action deletes: placement, digest, and the upload version
recorded when the delete intent was written. -/
structure Target where
  /-- The placement. -/
  placement : Nat
  /-- The digest. -/
  digest : Nat
  /-- The upload version the delete is conditional on. -/
  version : Nat
  deriving DecidableEq, Repr

/-- The job table of one run's actions. Jobs and workers are numbered, and a
job's result carries no data: the object is confirmed deleted or absent. -/
abbrev Jobs := Hub.Job.State Nat Nat Unit Target

/-- The action phase a run sees for a job phase. -/
def phaseOf : Hub.Job.Phase Nat Unit → ActionPhase
  | .blocked | .pending | .retry _ => .waiting
  | .claimed _ _ => .sent
  | .succeeded _ => .confirmed
  | .dead _ => .dead

/-- A job is terminal exactly when its action is. -/
theorem phaseOf_terminal (phase : Hub.Job.Phase Nat Unit) :
    (phaseOf phase).terminal = phase.terminal := by
  cases phase <;> rfl

/-- An action is confirmed exactly when its job succeeded. -/
theorem phaseOf_confirmed (phase : Hub.Job.Phase Nat Unit) :
    phaseOf phase = .confirmed ↔ phase = .succeeded () := by
  cases phase <;> simp [phaseOf]

/-- **A sent action always has an exit.** Whatever became of the worker that
claimed it, some continuation without an operator brings the action to
`confirmed` or `dead`. -/
theorem action_exits {tm : Hub.Job.Timing} {s : Jobs} {j : Hub.Job.Job Nat Nat Unit Target}
    (present : j ∈ s.jobs) {owner expires : Nat} (sent : j.phase = .claimed owner expires)
    (worker : Nat) :
    CanReach (Hub.Job.AutoStep tm)
      (fun t => ∃ j' ∈ t.jobs, j'.id = j.id ∧ (phaseOf j'.phase).terminal = true) s := by
  obtain ⟨t, run, j', present', same, done⟩ := Hub.Job.claimed_can_exit present sent worker ()
  exact ⟨t, run, j', present', same, (phaseOf_terminal _).trans done⟩

/-- **A confirmation is recorded at most once,** however many workers
claimed the action and however many times a reply was lost. -/
theorem action_result_once {tm : Hub.Job.Timing} {s : Jobs} (inv : Hub.Job.Inv tm s)
    {j : Hub.Job.Job Nat Nat Unit Target} (present : j ∈ s.jobs) : j.recorded.length ≤ 1 :=
  Hub.Job.result_recorded_once inv present

/-- **A worker whose claim was taken over cannot record.** After another
worker claims the action, the earlier worker's confirmation and failure are
refused by the claim number. -/
theorem stale_worker_refused {tm : Hub.Job.Timing} (valid : tm.Valid) {s : Jobs}
    (inv : Hub.Job.Inv tm s) {j : Hub.Job.Job Nat Nat Unit Target} (present : j ∈ s.jobs)
    {worker now : Nat} (allowed : Hub.Job.Allowed tm s (.claim j.id worker now)) (later : Nat) :
    ¬ Hub.Job.Allowed tm (Hub.Job.apply tm s (.claim j.id worker now))
        (.complete j.id j.claims () later) ∧
      ¬ Hub.Job.Allowed tm (Hub.Job.apply tm s (.claim j.id worker now))
        (.fail j.id j.claims later) :=
  let fenced := Hub.Job.reclaim_fences_old_owner valid inv present allowed () later
  ⟨fenced.2.1, fenced.2.2⟩

/-! ## Deleting at the provider -/

/-- How Hub deletes an object at a placement. -/
inductive DeleteMode where
  /-- One conditional request naming the upload version. -/
  | conditional
  /-- A `head` and an unconditional delete, serialized with every writer of
  the key by Hub. -/
  | serialized
  /-- Do not delete: record the object as leaked. -/
  | refuse
  deriving DecidableEq, Repr

/-- The mode for each class of provider. -/
def deleteMode : Hub.Store.DeleteClass → DeleteMode
  | .conditional => .conditional
  | .unsupported => .serialized
  | .ignored => .refuse

/-- A provider that ignores the condition is never sent a delete, and the
other two classes each get the mode their answer supports. -/
theorem deleteMode_refuses_ignored :
    deleteMode .ignored = .refuse ∧ deleteMode .conditional = .conditional ∧
      deleteMode .unsupported = .serialized :=
  ⟨rfl, rfl, rfl⟩

/-- **A conditional delete removes the object only at the version named.**
When the object under the key is a different upload from the one the
request names, the provider changes nothing. A replacement pushed after the
delete intent was recorded survives the delete, however late it arrives. -/
theorem conditional_delete_exact (p : Hub.Store.Placement Nat) (key : Nat)
    (condition : Hub.Store.Condition) {o : Hub.Store.Object} (stored : p.objects key = some o)
    (replaced : o.upload ≠ condition.upload) :
    (Hub.Store.apply .conditional p (.deleteIfMatch key condition)).2 = p := by
  have fails : condition.holds o = false := by
    cases held : condition.holds o with
    | false => rfl
    | true => exact absurd (Hub.Store.Condition.holds_upload held) replaced
  simp [Hub.Store.apply, stored, fails]

/-- A conditional delete never touches another key. -/
theorem conditional_delete_spares_other_keys (p : Hub.Store.Placement Nat) (key other : Nat)
    (condition : Hub.Store.Condition) (differs : other ≠ key) :
    (Hub.Store.apply .conditional p (.deleteIfMatch key condition)).2.objects other =
      p.objects other := by
  simp only [Hub.Store.apply]
  split
  · split
    · simp [Hub.Store.Placement.remove, Map.erase, differs]
    · rfl
  · rfl

/-- **A provider that ignores the condition deletes a replacement.** The
same request that the conditional class refuses removes the newer object.
This is why `deleteMode` refuses the class. -/
theorem ignored_condition_deletes_replacement (p : Hub.Store.Placement Nat) (key : Nat)
    (condition : Hub.Store.Condition) :
    (Hub.Store.apply .ignored p (.deleteIfMatch key condition)).2.objects key = none := by
  simp [Hub.Store.apply, Hub.Store.Placement.remove, Map.erase]

/-! ## Pulls -/

/-- Serves a pull of a digest. `active` gives the entity tag the catalog
holds for a digest whose row is active, and nothing for a row that is
tombstoned, deleting, or absent. The object is read conditionally on that
tag and served only if its digest is the one asked for. -/
def pull (cls : Hub.Store.DeleteClass) (p : Hub.Store.Placement Nat) (active : Nat → Option Nat)
    (digest : Nat) : Option Hub.Store.Object :=
  match active digest with
  | none => none
  | some etag =>
    match (Hub.Store.apply cls p (.getIfMatch digest etag)).1 with
    | .found o => if o.digest = digest then some o else none
    | _ => none

/-- **A pull serves only catalogued bytes.** What it returns is the object
stored under the digest, its digest is the digest asked for, its entity tag
is the catalogued one, and the catalog row is active. -/
theorem pull_exact {cls : Hub.Store.DeleteClass} {p : Hub.Store.Placement Nat}
    {active : Nat → Option Nat} {digest : Nat} {o : Hub.Store.Object}
    (served : pull cls p active digest = some o) :
    o.digest = digest ∧ p.objects digest = some o ∧ active digest = some o.etag := by
  unfold pull at served
  cases catalogued : active digest with
  | none => simp [catalogued] at served
  | some etag =>
    simp only [catalogued, Hub.Store.apply] at served
    cases stored : p.objects digest with
    | none => simp [stored] at served
    | some found =>
      simp only [stored] at served
      by_cases tag : found.etag = etag
      · simp only [tag, ite_true] at served
        split at served
        · next same =>
          cases served
          exact ⟨same, rfl, by rw [tag]⟩
        · cases served
      · simp [tag] at served

/-- A digest whose catalog row is not active is not served, even while its
object is still stored. -/
theorem pull_refuses_uncatalogued (cls : Hub.Store.DeleteClass) (p : Hub.Store.Placement Nat)
    {active : Nat → Option Nat} {digest : Nat} (inactive : active digest = none) :
    pull cls p active digest = none := by
  simp [pull, inactive]

end Hub.Oci.Actions
