import Hub.Cache.Check

/-!
# What each rule is for

Seven runs, each under the protocol with exactly one rule relaxed to what the
current implementation does, each ending in a state the invariant forbids.
Every run is replayed by the same `allowed` and `apply` as the specification,
so each is a real interleaving and not a paraphrase of one. For each run the
specification refuses a step of it, and the theorem says which.

All six share one opening: a store path with hash 3 is uploaded, archive
first, and catalogued by an inventory; a first sweep is planned and
acknowledged; a second mark finds the path unrooted and a second plan lists
it. The runs differ in what races with applying that plan.

| Rule relaxed | What goes wrong |
| --- | --- |
| apply sees write tickets | an uploader admitted before the apply publishes a narinfo whose archive the apply deletes (`skew_serves_narinfo_without_nar`) |
| ... and deletion compares the upload version | the re-uploaded narinfo, byte-identical to the old one, is itself deleted (`etag_only_deletes_fresh_upload`); with the version compared it survives (`exact_identity_spares_fresh_upload`) |
| marking compares the epoch | a path rooted while the mark ran is tombstoned (`live_root_query_collects_rooted`) |
| only covered tickets are pruned | an accepted upload is stored but never catalogued, and nothing fences it (`pruned_ticket_orphans_upload`) |
| scanning excludes deletion | a scan taken before the deletion is published after it: the path is active again and recorded present over an empty store (`stale_scan_resurrects`) |
| an archive waits for its narinfo to be confirmed gone | the narinfo's job is abandoned, the archive is deleted anyway, and a narinfo is served with no archive (`lax_dependency_serves_narinfo_without_nar`) |
| ... and a dependency waits for its referrers | a dependency's narinfo is deleted while a narinfo referring to it is still stored (`bottom_up_serves_broken_closure`) |

## Theorems

* `witnesses_reaches`: a replay that ends in a bad state is a run of the
  relaxed protocol reaching one.
* `skew_serves_narinfo_without_nar`, `skew_refused`
* `etag_only_deletes_fresh_upload`, `exact_identity_spares_fresh_upload`
* `live_root_query_collects_rooted`, `live_root_query_refused`
* `pruned_ticket_orphans_upload`, `prune_uncovered_refused`
* `stale_scan_resurrects`, `stale_scan_refused`
* `lax_dependency_serves_narinfo_without_nar`, `lax_dependency_refused`
* `bottom_up_serves_broken_closure`, `bottom_up_refused`
-/

namespace Hub.Cache.Counterexample

/-- The counterexamples run in a deployment with two placements. A failure
exhibited with two is a failure of the rule for any deployment that has at
least those two. -/
local instance twoPlacements : Placements := ⟨2⟩

/-- The placement the runs write to. -/
def primary : Placement := ⟨0, by decide⟩

/-- A second placement, which the runs leave empty. -/
def replica : Placement := ⟨1, by decide⟩

/-- A world where each store path has its own archive, store path 1 refers
to store path 2, and nothing else refers to anything. -/
def world : World :=
  { narOf := fun h => h, refsOf := fun h => if h = 1 then [2] else [], quota := 1000000 }

/-- The production timing with a ten second unreferenced grace and short
retentions, so the runs use small clock readings. -/
def timing : Timing :=
  { Timing.standard with unreferencedGrace := 10, planTtl := 100, ticketRetention := 50 }

/-- Whether replaying steps from an empty cache accepts every one and ends in
a state satisfying a test. -/
def witnesses (pol : Policy) (events : List Event) (bad : State → Bool) : Bool :=
  match replay pol world timing State.initial events with
  | .ok t => bad t
  | .error _ => false

/-- Whether replaying steps from an empty cache is first refused at an
index. -/
def refusedAt (pol : Policy) (events : List Event) (index : Nat) : Bool :=
  match replay pol world timing State.initial events with
  | .ok _ => false
  | .error (i, _) => i == index

/-- A replay that ends in a bad state is a run of the relaxed protocol that
reaches one. -/
theorem witnesses_reaches {pol : Policy} {events : List Event} {bad : State → Bool}
    (h : witnesses pol events bad = true) :
    ∃ t, Star (StepUnder pol world timing) State.initial t ∧ bad t = true := by
  unfold witnesses at h
  split at h
  · next t done => exact ⟨t, replay_reaches done, h⟩
  · cases h

/-- The narinfo of store path 3 on the primary placement. -/
def narinfoLoc : Loc := ⟨primary, .narinfo 3⟩

/-- The archive of store path 3 on the primary placement. -/
def narLoc : Loc := ⟨primary, .nar 3⟩

/-- The job deleting the narinfo, created by the apply at epoch 4. -/
def narinfoJob : JobId := ⟨narinfoLoc, 4⟩

/-- The job deleting the archive, created by the apply at epoch 4. -/
def narJob : JobId := ⟨narLoc, 4⟩

/-- Store path 3 is uploaded, archive first, and catalogued. -/
def published : List Event :=
  [.ticketBegin 1 (.nar 3) primary 100 1, .upload 1 503, .ticketComplete 1 2,
   .ticketBegin 2 (.narinfo 3) primary 10 3, .upload 2 103, .ticketComplete 2 4,
   .inventoryBegin 50, .inventoryScan 1 primary, .inventoryScan 1 replica,
   .inventoryPublish 1 55]

/-- A first sweep is planned and acknowledged. -/
def acknowledged : List Event :=
  [.markBegin 1 100, .markComplete 1 [] [], .planCreate 1 [⟨3, 1, 100⟩] [] 110, .acknowledge 1 111]

/-- A second mark finds the path unrooted and a second plan lists it. -/
def planned : List Event :=
  [.markBegin 2 120, .markComplete 2 [] [], .planCreate 2 [⟨3, 1, 100⟩] [] 121]

/-- A worker deletes the narinfo and records the job succeeded. -/
def deleteNarinfo : List Event :=
  [.job (.claim narinfoJob 1 131), .land narinfoJob 0, .respond narinfoJob 1 .deleted,
   .job (.complete narinfoJob 1 .deleted 132)]

/-- A worker deletes the archive and records the job succeeded. -/
def deleteNar : List Event :=
  [.job (.release narJob), .job (.claim narJob 1 133), .land narJob 0,
   .respond narJob 1 .deleted, .job (.complete narJob 1 .deleted 134)]

/-- A narinfo is stored with no archive beside it. -/
def narinfoWithoutNar (t : State) : Bool :=
  (t.store narinfoLoc).isSome && (t.store narLoc).isNone

/-! ## Apply does not see write tickets -/

/-- An uploader is admitted to republish the narinfo just before the apply,
and uploads just after the collection finished. -/
def skewRun : List Event :=
  published ++ acknowledged ++ planned ++
    [.ticketBegin 20 (.narinfo 3) primary 10 121, .gcApply 2 122] ++
    deleteNarinfo ++ deleteNar ++ [.upload 20 103]

/-- **Write skew between ticket begin and apply serves a narinfo with no
archive.** The uploader saw no deletion when it was admitted; the apply saw
no ticket. Comparing upload versions does not help: both deletions removed
exactly the old objects. -/
theorem skew_serves_narinfo_without_nar :
    ∃ t, Star (StepUnder { Policy.strict with applyFencesTickets := false } world timing)
        State.initial t ∧ narinfoWithoutNar t = true :=
  witnesses_reaches (events := skewRun) (by decide)

/-- The specification accepts the apply of that run and skips the candidate,
because a ticket holds its narinfo: nothing is tombstoned and no job is
created, so the first step of the deletion is refused. -/
theorem skew_refused : refusedAt .strict skewRun 19 = true := by decide

/-! ## Deletion compares tag and size only -/

/-- The uploader republishes the same bytes before the narinfo's delete
request lands. -/
def identicalRun : List Event :=
  published ++ acknowledged ++ planned ++
    [.ticketBegin 20 (.narinfo 3) primary 10 121, .gcApply 2 122, .upload 20 103,
     .ticketComplete 20 123, .job (.claim narinfoJob 1 200), .land narinfoJob 0]

/-- **A delete conditional on tag and size deletes a fresh upload of the
same bytes.** The upload completed under a ticket that still holds, and its
narinfo is gone. -/
theorem etag_only_deletes_fresh_upload :
    ∃ t, Star (StepUnder ⟨false, false, true, true, true, true⟩ world timing) State.initial t ∧
      ((t.store narinfoLoc).isNone && holdsOn world t.tickets (.narinfo 3)) = true :=
  witnesses_reaches (events := identicalRun) (by decide)

/-- With the upload version compared, the same run leaves the fresh upload
in place. -/
theorem exact_identity_spares_fresh_upload :
    ∃ t, Star (StepUnder { Policy.strict with applyFencesTickets := false } world timing)
        State.initial t ∧ (t.store narinfoLoc).isSome = true :=
  witnesses_reaches (events := identicalRun) (by decide)

/-! ## Marking against the live roots -/

/-- A root is created while the second mark is running. -/
def liveRootRun : List Event :=
  published ++ acknowledged ++
    [.markBegin 2 120, .root (.rootCreate 1 3 none), .markComplete 2 [] [],
     .planCreate 2 [⟨3, 1, 100⟩] [] 121, .gcApply 2 122]

/-- **A mark that does not compare the epoch tombstones a rooted path.** The
marker read the roots before the root was created and its result is accepted
as current. -/
theorem live_root_query_collects_rooted :
    ∃ t, Star (StepUnder { Policy.strict with markFenced := false } world timing)
        State.initial t ∧
      (!isActive t.objects 3 && decide (3 ∈ Roots.activeAt t.roots 122)) = true :=
  witnesses_reaches (events := liveRootRun) (by decide)

/-- The specification refuses to complete that mark: the epoch moved. -/
theorem live_root_query_refused : refusedAt .strict liveRootRun 16 = true := by decide

/-! ## Pruning uncovered tickets -/

/-- Both tickets are pruned by age before any inventory ran. -/
def pruneRun : List Event :=
  [.ticketBegin 1 (.nar 3) primary 100 1, .upload 1 503, .ticketComplete 1 2,
   .ticketBegin 2 (.narinfo 3) primary 10 3, .upload 2 103, .ticketComplete 2 4,
   .ticketPrune 1 1000, .ticketPrune 2 1000,
   .inventoryBegin 1001, .inventoryScan 1 primary, .inventoryScan 1 replica,
   .inventoryPublish 1 1006]

/-- **Pruning a ticket no inventory covered orphans its upload.** The
narinfo is stored and served, no catalog row knows it, and no ticket fences
it: collection can never account for it, and a later sweep of the archive
it names has nothing to stop it. -/
theorem pruned_ticket_orphans_upload :
    ∃ t, Star (StepUnder { Policy.strict with pruneCoveredOnly := false } world timing)
        State.initial t ∧
      ((t.store narinfoLoc).isSome && !catalogued t.objects 3 && t.tickets.isEmpty) = true :=
  witnesses_reaches (events := pruneRun) (by decide)

/-- The specification refuses the first prune: the ticket is not covered. -/
theorem prune_uncovered_refused : refusedAt .strict pruneRun 6 = true := by decide

/-! ## Scanning during deletion -/

/-- A scan is taken before the apply and published after the deletion. -/
def staleScanRun : List Event :=
  published ++ acknowledged ++ planned ++
    [.inventoryBegin 121, .inventoryScan 2 primary, .inventoryScan 2 replica, .gcApply 2 122] ++
    deleteNarinfo ++ deleteNar ++
    [.close narinfoJob 0, .close narJob 0, .inventoryPublish 2 140]

/-- **A scan that overlaps a deletion resurrects the deleted path.** The
published generation says the path is active and its narinfo present; the
store holds nothing. -/
theorem stale_scan_resurrects :
    ∃ t, Star (StepUnder { Policy.strict with scanExcludesDeletion := false } world timing)
        State.initial t ∧
      (isActive t.objects 3 && (t.store narinfoLoc).isNone &&
        decide (t.presence narinfoLoc ≠ .missing)) = true :=
  witnesses_reaches (events := staleScanRun) (by decide)

/-- The specification refuses the apply of that run: an inventory is
building. -/
theorem stale_scan_refused : refusedAt .strict staleScanRun 20 = true := by decide

/-! ## A merely terminal prerequisite -/

/-- The narinfo's job is abandoned and the archive's job runs anyway. -/
def laxRun : List Event :=
  published ++ acknowledged ++ planned ++
    [.gcApply 2 122, .job (.abandon narinfoJob 200), .job (.release narJob),
     .job (.claim narJob 1 202), .land narJob 0]

/-- **Treating an abandoned narinfo job as done serves a narinfo with no
archive.** The narinfo was never deleted; its archive was. -/
theorem lax_dependency_serves_narinfo_without_nar :
    ∃ t, Star (StepUnder { Policy.strict with strictDependency := false } world timing)
        State.initial t ∧ narinfoWithoutNar t = true :=
  witnesses_reaches (events := laxRun) (by decide)

/-- The specification refuses to release the archive's job: its prerequisite
did not succeed. -/
theorem lax_dependency_refused : refusedAt .strict laxRun 19 = true := by decide

/-! ## Deleting a dependency before its referrer -/

/-- Store path 1 refers to store path 2. Both are uploaded, dependencies
first, collected in one plan, and the dependency's narinfo is deleted
first. -/
def bottomUpRun : List Event :=
  [.ticketBegin 1 (.nar 2) primary 100 1, .upload 1 502, .ticketComplete 1 2,
   .ticketBegin 2 (.narinfo 2) primary 10 3, .upload 2 102, .ticketComplete 2 4,
   .ticketBegin 3 (.nar 1) primary 100 5, .upload 3 501, .ticketComplete 3 6,
   .ticketBegin 4 (.narinfo 1) primary 10 7, .upload 4 101, .ticketComplete 4 8,
   .inventoryBegin 50, .inventoryScan 1 primary, .inventoryScan 1 replica,
   .inventoryPublish 1 55,
   .markBegin 1 100, .markComplete 1 [] [], .planCreate 1 [⟨1, 1, 100⟩, ⟨2, 1, 100⟩] [] 110,
   .acknowledge 1 111,
   .markBegin 2 120, .markComplete 2 [] [], .planCreate 2 [⟨1, 1, 100⟩, ⟨2, 1, 100⟩] [] 121,
   .gcApply 2 122,
   .job (.claim ⟨⟨primary, .narinfo 2⟩, 6⟩ 1 131), .land ⟨⟨primary, .narinfo 2⟩, 6⟩ 0]

/-- **Deleting bottom-up serves a path whose dependency is gone.** With the
claim-time check off, the dependency's narinfo is deleted while the narinfo
that refers to it is still stored; if the referrer's own deletion is then
abandoned, the next inventory makes it an active path with a missing
dependency for good. -/
theorem bottom_up_serves_broken_closure :
    ∃ t, Star (StepUnder { Policy.strict with strictDependency := false } world timing)
        State.initial t ∧
      ((t.store ⟨primary, .narinfo 1⟩).isSome && (t.store ⟨primary, .narinfo 2⟩).isNone) =
        true :=
  witnesses_reaches (events := bottomUpRun) (by decide)

/-- The specification refuses to claim the dependency's job while its
referrer's narinfo is not confirmed gone. -/
theorem bottom_up_refused : refusedAt .strict bottomUpRun 24 = true := by decide

end Hub.Cache.Counterexample
