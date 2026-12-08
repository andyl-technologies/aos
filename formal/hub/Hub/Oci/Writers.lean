import Hub.Oci.Safety

/-!
# Every writer of a registry, classified

`Hub.Oci.Gc` allows two classes of writer and no third:

* **catalog-affecting**: compares the lock and the fence on the registry
  state row and advances the mutation epoch, in the transaction of its
  change;
* **quiet**: does neither, because its change can make no applicable plan
  inapplicable and endanger no kept object.

The garbage collector's and the deletion operation's own steps are a
separate, closed list: they are the holders of the lock and the fence.

This module lists the writers Hub has, by the operation that performs them,
and assigns each a step of `Hub.Oci.Gc` that stands for its effect on the
registry (`representative`). The class of a writer is the class of that
step. A writer added later must be added here, and `ordinary_classified`
then requires it to fall in one of the two classes; a writer that reads the
lock without being bound to the state row has no step to stand for it.

| Writer | Step | Class |
| --- | --- | --- |
| start an upload session | `addRoot upload` | catalog-affecting |
| append a chunk to staging | `put` | quiet |
| cancel or expire an upload session | `dropRoot upload` | quiet |
| take a materialization claim | `claim` | catalog-affecting |
| write the canonical object | `put` | quiet |
| complete a blob upload | `catalog` | catalog-affecting |
| release a claim | `releaseClaim` | quiet |
| put a manifest | `catalog` | catalog-affecting |
| create or move a tag | `addRoot tag` | catalog-affecting |
| delete a tag | `dropRoot tag` | quiet |
| delete a manifest from a repository | `dropRoot history` | quiet |
| project a release or channel (the indexer) | `addRoot release` | catalog-affecting |
| withdraw a release root | `dropRoot release` | quiet |
| begin a publication | `addRoot publication` | catalog-affecting |
| end a publication | `dropRoot publication` | quiet |
| take a pull or mirror lease | `addRoot lease` | catalog-affecting |
| drop or expire a lease | `dropRoot lease` | quiet |
| change the grace period | `setGrace` | catalog-affecting |
| enable or disable a route | `setRoute` | catalog-affecting |

A step that moves a tag is a `dropRoot` of the old digest and an `addRoot`
of the new one in one transaction; it is catalog-affecting because one of
its parts is.

There is no writer that stamps `unreferenced_since` on its own: the stamp is
part of `dropRoot` and of nothing else.

## Theorems

* `ordinary_classified`: every ordinary writer is catalog-affecting or
  quiet, and not both.
* `catalog_affecting_serialized`: a catalog-affecting writer commits only
  with the lock and fence free and advances the epoch.
* `quiet_harmless`: a quiet writer leaves every applicable plan
  applicable.
* `machinery_closed`: the steps that are neither are exactly those of the
  collector, the repairer, and the deletion operation.
-/

namespace Hub.Oci.Writers

/-- The operations of Hub that write to a registry. -/
inductive Writer where
  /-- Start an upload session. -/
  | uploadStart
  /-- Append a chunk to a staging object. -/
  | chunkAppend
  /-- Cancel or expire an upload session. -/
  | uploadEnd
  /-- Take a materialization claim on a digest. -/
  | claimTake
  /-- Write the canonical object under a claim. -/
  | canonicalWrite
  /-- Complete a blob upload: insert the blob row. -/
  | blobComplete
  /-- Release a materialization claim. -/
  | claimRelease
  /-- Put a manifest: insert its row and its edges. -/
  | manifestPut
  /-- Create or move a tag. -/
  | tagSet
  /-- Delete a tag. -/
  | tagDelete
  /-- Delete a manifest from a repository. -/
  | manifestDelete
  /-- Project a release or a channel into tags and release roots. -/
  | releaseProject
  /-- Withdraw a release root. -/
  | releaseWithdraw
  /-- Begin a publication that will name the digest. -/
  | publicationBegin
  /-- End a publication. -/
  | publicationEnd
  /-- Take a lease on a digest for a pull-through or a mirror. -/
  | leaseTake
  /-- Drop or expire a lease. -/
  | leaseDrop
  /-- Change the registry's grace period. -/
  | graceChange
  /-- Enable or disable a route to the registry. -/
  | routeChange
  /-- Plan a garbage-collection run. -/
  | gcPlan
  /-- Apply a garbage-collection run. -/
  | gcApply
  /-- Record a delete request of a run. -/
  | gcDispatch
  /-- Finalize a garbage-collection run. -/
  | gcFinalize
  /-- Record a delete request of a repair plan. -/
  | repairApply
  /-- Set the purge fence. -/
  | purgeFence
  /-- Release the purge fence. -/
  | purgeRelease
  deriving DecidableEq, Repr

/-- Whether a writer is ordinary: not a step of the collector, the repairer,
or the deletion operation. -/
def Writer.ordinary : Writer → Bool
  | .gcPlan | .gcApply | .gcDispatch | .gcFinalize | .repairApply | .purgeFence
  | .purgeRelease => false
  | _ => true

/-- The step of the registry protocol that stands for a writer's effect. The
arguments are placeholders; the class of a step does not depend on them. -/
def representative : Writer → Event
  | .uploadStart => .addRoot .upload 0 0
  | .chunkAppend => .put 0 0
  | .uploadEnd => .dropRoot .upload 0 0 0
  | .claimTake => .claim 0
  | .canonicalWrite => .put 0 0
  | .blobComplete => .catalog 0 [] [] 0 0
  | .claimRelease => .releaseClaim 0
  | .manifestPut => .catalog 0 [] [] 0 0
  | .tagSet => .addRoot .tag 0 0
  | .tagDelete => .dropRoot .tag 0 0 0
  | .manifestDelete => .dropRoot .history 0 0 0
  | .releaseProject => .addRoot .release 0 0
  | .releaseWithdraw => .dropRoot .release 0 0 0
  | .publicationBegin => .addRoot .publication 0 0
  | .publicationEnd => .dropRoot .publication 0 0 0
  | .leaseTake => .addRoot .lease 0 0
  | .leaseDrop => .dropRoot .lease 0 0 0
  | .graceChange => .setGrace 0
  | .routeChange => .setRoute false
  | .gcPlan => .plan 0 0 [] [] false 0
  | .gcApply => .apply 0 0
  | .gcDispatch => .dispatch 0 0
  | .gcFinalize => .finalize 0
  | .repairApply => .repair 0 0 0
  | .purgeFence => .fenceTake 0
  | .purgeRelease => .fenceRelease 0

/-- **No third class.** Every ordinary writer is catalog-affecting or quiet,
and not both. -/
theorem ordinary_classified (w : Writer) (ordinary : w.ordinary = true) :
    ((representative w).writer = true ∧ (representative w).quiet = false) ∨
      ((representative w).writer = false ∧ (representative w).quiet = true) := by
  cases w <;> first
    | exact .inl ⟨rfl, rfl⟩
    | exact .inr ⟨rfl, rfl⟩
    | cases ordinary

/-- The steps that are neither catalog-affecting nor quiet are exactly those
of the collector, the repairer, and the deletion operation. -/
theorem machinery_closed (w : Writer) :
    w.ordinary = false ↔
      (representative w).writer = false ∧ (representative w).quiet = false := by
  cases w <;> decide

/-- **A catalog-affecting writer is serialized with every plan.** It commits
only while no run holds the lock and no deletion holds the fence, and it
advances the epoch, so any plan captured before it can no longer apply. -/
theorem catalog_affecting_serialized {s : State} {e : Event} (isWriter : e.writer = true)
    (ok : Allowed s e) :
    s.lock = none ∧ s.fence = none ∧ (apply s e).epoch = s.epoch + 1 :=
  let checked := writer_checks_and_bumps isWriter ok
  ⟨checked.1, checked.2.1, checked.2.2.1⟩

/-- **A quiet writer cannot invalidate a plan.** An apply that was allowed
before a quiet writer commits is allowed after it, which is why the writer
may skip the comparison and leave the epoch alone. -/
theorem quiet_harmless {s : State} {e : Event} {r now : Nat} (isQuiet : e.quiet = true)
    (ok : Allowed s e) (ready : Allowed s (.apply r now)) : Allowed (apply s e) (.apply r now) :=
  quiet_keeps_applicable isQuiet ok ready

end Hub.Oci.Writers
